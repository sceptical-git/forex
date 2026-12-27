/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: fat_driver.cpp
 *  Dateisystem-Treiber für FAT12/16/32. Bietet Funktionen zum Navigieren und Auslesen
 *  der Ordnerstruktur inkl. der Möglichkeit zur Einbindung gelöschter Ordner als virtuelle Ordner im Stamm-Ordner
 *  und den Zugriff auf einzelne Kluster.
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizens, siehe license.txt.
 *
 ***************************************************************************************************************/

#include "include/fat_driver.h"

UDWORD fat_driver::clutosec(UDWORD cluster)
{
    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) )
    {
        return 0x00000000;
    }

    cluster -= 2;

    return (_sdata + (cluster * _fi.secsperclu));
}

fat_driver::fat_driver(void)
{
    _h = NULL;
    _lasterror = ERR_OK;
    _pbs = 0;
    _p1fat = 0;
    _p2fat = 0;
    _sfat1 = 0;
    _sfat2 = 0;
    _sdata = 0;
    _sroot = 0;
    _srcurfat = 0xFFFFFFFF;
    _ccurbase = 0;
    _ccur = 0;
    _rootpage = false;
    _nrootpages = 0;
    _currootpage = 0;
    _datainit = false;
    _clusperdata = 0;
    _offsec = 0;
    _root = false;
    _ccurdir = 0;
    _ccurdirch = 0;
    _curidx = 0;
    _cprevdir = 0;
    _roottmp = false;
    _ccurdirtmp = 0;
    _ccurdirchtmp = 0;
    _curidxtmp = 0;
    _cprevdirtmp = 0;
    _vdiropen = false;
    _vdirlist = false;
    _vdiridx = 0;

    _fi.fs = FS_UNKNOWN;
    _fi.secsize = 0;
    _fi.secsperclu = 0;
    _fi.nrsecs = 0;
    _fi.nfats = 0;
    _fi.nrootents = 0;
    _fi.nsecs = 0;
    _fi.nsecsperfat = 0;
    _fi.rootclu32 = 0;
    _fi.nsecs32 = 0;
    _fi.nsecsperfat32 = 0;
    _fi.nclusters = 0;
    _fi.clastalloc = 0;
    _fi.nfreeclusters = 0;
    _fi.formatted = false;
    _fi.fat_mismatch = false;
}

bool fat_driver::init(hal *h)
{
    source_info si;
    UDWORD pages;
    UDWORD nslastpage;
    UDWORD sfat1,sfat2;
    UDWORD itr1,itr2;
    UDWORD cluster;
    UDWORD nclusalloc;
    bool eq;

    if(h == NULL) {_lasterror = FATERR_HAL; return false;}

    _lasterror = ERR_OK;
    _srcurfat = 0xFFFFFFFF;
    _datainit = false;
    _rootpage = false;
    _vdirs.clear();
    _vdcomplete.clear();
    _vdiropen = false;
    _vdirlist = false;
    _vdiridx = 0;
    _lfname.clear();

    // Info von HAL-Objekt
    h->getHalInfo(_hi);
    if(!h->getSourceInfo(si)) {_lasterror = FATERR_HAL; return false;}

    // HAL-Zustand prüfen: Quelle muss geöffnet sein und entweder Partition oder Volume offen sein
    if(!si.open || (!si.partitionopen && !si.volumeopen)) {_lasterror = FATERR_HAL; return false;}

    // Pages anfordern
    if(!h->regPage(_pbs)) {_lasterror = FATERR_HAL; return false;}
    if(!h->readPage(0,_pbs)) {_lasterror = FATERR_HAL; return false;}
    if(!h->regPage(_p1fat)) {_lasterror = FATERR_HAL; return false;}
    if(!h->regPage(_p2fat)) {_lasterror = FATERR_HAL; return false;}

    // FAT-Version erkennen
    _fi.fs = FS_UNKNOWN;
    if( (h->getBYTE(GT_PAGE,_pbs,0x36) == 'F') &&
        (h->getBYTE(GT_PAGE,_pbs,0x37) == 'A') &&
        (h->getBYTE(GT_PAGE,_pbs,0x38) == 'T') &&
        (h->getBYTE(GT_PAGE,_pbs,0x39) == '1') )
    {
        if(h->getBYTE(GT_PAGE,_pbs,0x3A) == '2') _fi.fs = FS_FAT12;
        if(h->getBYTE(GT_PAGE,_pbs,0x3A) == '6') _fi.fs = FS_FAT16;
    } else {
        if( (h->getBYTE(GT_PAGE,_pbs,0x52) == 'F') &&
            (h->getBYTE(GT_PAGE,_pbs,0x53) == 'A') &&
            (h->getBYTE(GT_PAGE,_pbs,0x54) == 'T') &&
            (h->getBYTE(GT_PAGE,_pbs,0x55) == '3') &&
            (h->getBYTE(GT_PAGE,_pbs,0x56) == '2') )
        {
            _fi.fs = FS_FAT32;
        }
    }

    if(_fi.fs == FS_UNKNOWN) {_lasterror = FATERR_HAL; return false;}

    // Werte auslesen und auf Gültigkeit prüfen, setzen interner Werte
    _fi.secsize = h->getUWORD(GT_PAGE,_pbs,0x0B);
    if(_fi.secsize != 512) {_lasterror = FATERR_BOOT; return false;}

    _fi.secsperclu = h->getUBYTE(GT_PAGE,_pbs,0x0D);
    if( (_fi.secsperclu != 1) &&
        (_fi.secsperclu != 2) &&
        (_fi.secsperclu != 4) &&
        (_fi.secsperclu != 8) &&
        (_fi.secsperclu != 16) &&
        (_fi.secsperclu != 32) &&
        (_fi.secsperclu != 64) &&
        (_fi.secsperclu != 128) )
    {
        _lasterror = FATERR_BOOT;
        return false;
    }

    _fi.nrsecs = h->getUWORD(GT_PAGE,_pbs,0x0E);
    if(_fi.nrsecs == 0) {_lasterror = FATERR_BOOT; return false;}

    _fi.nfats = h->getUBYTE(GT_PAGE,_pbs,0x10);
    if( (_fi.nfats < 1) || (_fi.nfats > 4) ) {_lasterror = FATERR_BOOT; return false;}

    _fi.nrootents = h->getUWORD(GT_PAGE,_pbs,0x11);
    if(_fi.nrootents && (_fi.fs == FS_FAT32)) {_lasterror = FATERR_BOOT; return false;}

    _fi.nsecs = h->getUWORD(GT_PAGE,_pbs,0x13);
    if(_fi.nsecs && (_fi.fs == FS_FAT32)) {_lasterror = FATERR_BOOT; return false;}

    _fi.nsecsperfat = h->getUWORD(GT_PAGE,_pbs,0x16);
    if(_fi.nsecsperfat && (_fi.fs == FS_FAT32)) {_lasterror = FATERR_BOOT; return false;}

    _fi.rootclu32 = h->getUDWORD(GT_PAGE,_pbs,0x2C);
    _fi.nsecs32 = h->getUDWORD(GT_PAGE,_pbs,0x20);
    _fi.nsecsperfat32 = h->getUDWORD(GT_PAGE,_pbs,0x24);

    if(_fi.fs == FS_FAT32)
    {
        if((_fi.nsecs32 == 0) || (_fi.nsecsperfat32 == 0)) {_lasterror = FATERR_BOOT; return false;}
        _sfat1 = _fi.nrsecs;
        pages = _fi.nsecsperfat32 / (_hi.datablocks / 2);
        nslastpage = _fi.nsecsperfat32 % (_hi.datablocks / 2);
        _sfat2 = _sfat1 + _fi.nsecsperfat32;
        _sdata = _sfat1 + (_fi.nfats * _fi.nsecsperfat32);
        if(_fi.nsecs32 <= _sdata) {_lasterror = FATERR_BOOT; return false;}
        _fi.nclusters = (_fi.nsecs32 - _sdata) / _fi.secsperclu;
    } else {
        UDWORD totalsecs = (_fi.nsecs != 0) ? _fi.nsecs : _fi.nsecs32;
        if((totalsecs == 0) || (_fi.nsecsperfat == 0) || (_fi.nrootents == 0)) {_lasterror = FATERR_BOOT; return false;}
        _sfat1 = _fi.nrsecs;
        pages = _fi.nsecsperfat / (_hi.datablocks / 2);
        nslastpage = _fi.nsecsperfat % (_hi.datablocks / 2);
        _sfat2 = _sfat1 + _fi.nsecsperfat;
        _sroot = _sfat1 + (_fi.nfats * _fi.nsecsperfat);
        UDWORD rootsecs = ((_fi.nrootents * 32) + _hi.blocksize - 1) / _hi.blocksize;
        _sdata = _sroot + rootsecs;
        if(totalsecs <= _sdata) {_lasterror = FATERR_BOOT; return false;}
        _fi.nclusters = (totalsecs - _sdata) / _fi.secsperclu;
        _nrootpages = (rootsecs + _hi.datablocks - 1) / _hi.datablocks;
    }

    _clusperdata = _hi.datablocks / _fi.secsperclu;
    _ccurbase = 2;
    _ccur = 2;

    // Zeiger auf HAL-Objekt übernehmen
    _h = h;

    // Vergleich FAT1 <-> FAT2 (falls mindestens 2 FATs vorhanden sind)
    eq = true;
    if(_fi.nfats >= 2)
    {
        sfat1 = _sfat1;
        sfat2 = _sfat2;
        for(itr1 = 0; itr1 < pages; itr1++)
        {
            if(!h->readDataSplit(sfat1,sfat2,(_hi.datablocks / 2))) {_lasterror = FATERR_HAL; return false;}
            for(itr2 = 0; itr2 < (_hi.datablocks / 2); itr2++)
            {
                if(!h->compare(CP_DD,itr2,itr2 + (_hi.datablocks / 2))) eq = false;
            }
            sfat1 += (_hi.datablocks / 2);
            sfat2 += (_hi.datablocks / 2);
        }
        if(nslastpage > 0)
        {
            if(!h->readDataSplit(sfat1,sfat2,static_cast<UWORD>(nslastpage))) {_lasterror = FATERR_HAL; return false;}
            for(itr2 = 0; itr2 < nslastpage; itr2++)
            {
                if(!h->compare(CP_DD,itr2,itr2 + nslastpage)) eq = false;
            }
        }
    }
    // Forensik-Verhalten: Abweichungen zwischen FAT1 und FAT2 als Flag vermerken, statt Image-Analyse abzubrechen
    _fi.fat_mismatch = !eq;

    // Prüfung FAT1 + Formatierung (inkl. letztem Cluster _fi.nclusters + 1)
    nclusalloc = 0;
    _fi.clastalloc = 0;
    _fi.nfreeclusters = 0;
    for(itr2 = 2; itr2 <= (_fi.nclusters + 1); itr2++)
    {
        cluster = getFATEntry(itr2);
        if(cluster == 0x00000001) {_lasterror = FATERR_FAT; return false;}
        if(!cluster)
        {
            _fi.nfreeclusters++;
        } else {
            nclusalloc++;
            _fi.clastalloc = itr2;
        }
    }

    _fi.formatted = false;
    if(_fi.fs == FS_FAT32)
    {
        if(nclusalloc < 2) _fi.formatted = true;
    } else {
        if(!nclusalloc) _fi.formatted = true;
    }

    // Stammverzeichnis öffnen und zum Initialisieren der Klusterdaten Kluster 2 laden
    if(!openRoot()) {_lasterror = FATERR_ROOT; return false;}
    readCluster(2);

    return true;
}

UBYTE fat_driver::getLastError(void)
{
    return static_cast<UBYTE>(_lasterror);
}

void fat_driver::getFatInfo(fat_info &fi)
{
    fi = _fi;
}

UDWORD fat_driver::getFATEntry(UDWORD cluster)
{
    UDWORD srfat;
    UWORD offset;
    UDWORD entry32;
    UWORD entry16;
    bool f12second = false;

    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) ) return FATENT_BAD;

    switch(_fi.fs)
    {
        case FS_FAT12:
        {
            if(cluster % 2) f12second = true;
            UDWORD byteoff = (cluster * 3) / 2;
            srfat = byteoff / 512;
            offset = static_cast<UWORD>(byteoff % 512);
            if(srfat != _srcurfat)
            {
                _h->readPage((_sfat1 + srfat),_p1fat);
                _srcurfat = srfat;
            }
            entry32 = _h->getUDWORD(GT_PAGE,_p1fat,offset);
            if(!f12second)
            {
                entry32 = entry32 & 0x00000FFF;
            } else {
                entry32 = (entry32 >> 4) & 0x00000FFF;
            }
            if(!entry32) return entry32;
            if(entry32 == 1) return FATENT_BAD;
            if( (entry32 > 1) && (entry32 < 0xFEF) ) return entry32;
            if(entry32 == 0xFF7) return FATENT_BAD;
            if( (entry32 >= 0xFF8) && (entry32 <= 0xFFF) ) return FATENT_END;
            return FATENT_BAD;
        }
        case FS_FAT16:
        {
            srfat = cluster / 256;
            offset = static_cast<UWORD>((cluster % 256) * 2);
            if(srfat != _srcurfat)
            {
                _h->readPage((_sfat1 + srfat),_p1fat);
                _srcurfat = srfat;
            }
            entry16 = _h->getUWORD(GT_PAGE,_p1fat,offset);
            if(!entry16) return static_cast<UDWORD>(entry16);
            if(entry16 == 1) return FATENT_BAD;
            if( (entry16 > 1) && (entry16 <= 0xFFF5) ) return static_cast<UDWORD>(entry16);
            if(entry16 == 0xFFF7) return FATENT_BAD;
            if(entry16 >= 0xFFF8) return FATENT_END;
            return FATENT_BAD;
        }
        case FS_FAT32:
        {
            srfat = cluster / 128;
            offset = static_cast<UWORD>((cluster % 128) * 4);
            if(srfat != _srcurfat)
            {
                _h->readPage((_sfat1 + srfat),_p1fat);
                _srcurfat = srfat;
            }
            entry32 = _h->getUDWORD(GT_PAGE,_p1fat,offset);
            entry32 = entry32 & 0x0FFFFFFF;
            if(!entry32) return entry32;
            if(entry32 == 1) return FATENT_BAD;
            if( (entry32 > 1) && (entry32 < 0x0FFFFFF5) ) return entry32;
            if(entry32 == 0x0FFFFFF7) return FATENT_BAD;
            if( (entry32 >= 0x0FFFFFF8) && (entry32 <= 0x0FFFFFFF) ) return FATENT_END;
            return FATENT_BAD;
        }
    }

    return FATENT_BAD;
}

bool fat_driver::_validChar(BYTE c)
{
    UBYTE uc = static_cast<UBYTE>(c);
    if( ((uc >= 33) && (uc <= 126)) ||
        ((uc >= 128) && (uc <= 228)) ||
        (uc >= 230) )
    {
        return true;
    } else {
        return false;
    }
}

bool fat_driver::validName(std::string &name)
{
    UWORD itr;
    bool point = false;

    for(itr = 0; itr < name.size(); itr++)
    {
        if(name.size() <= 12)
        {
            if( (name[itr] >= 'a') && (name[itr] <= 'z') ) name[itr] -= 32;
        }
        if(!_validChar(name[itr]))
        {
            if( (name[itr] == '.') && (!point) )
            {
                point = true;
            } else {
                return false;
            }
        }
    }

    return true;
}

void fat_driver::getChain(UDWORD cluster,chain_info &chi)
{
    UDWORD nextclu;

    chi.chain.clear();
    chi.state = false;

    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) )
    {
        return;
    }

    nextclu = cluster;
    chi.chain.push_back(nextclu);
    while(chi.chain.size() <= _fi.nclusters)
    {
        nextclu = getFATEntry(nextclu);
        if(nextclu == FATENT_END) {chi.state = true; break;}
        if(nextclu == FATENT_BAD) {chi.state = false; break;}
        if(nextclu == 0) {chi.state = false; break;}
        chi.chain.push_back(nextclu);
    }
}

bool fat_driver::freeCluster(UDWORD cluster)
{
    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) )
    {
        return false;
    }

    return (getFATEntry(cluster) == 0);
}

bool fat_driver::endCluster(UDWORD cluster)
{
    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) )
    {
        return false;
    }

    return (getFATEntry(cluster) == FATENT_END);
}

bool fat_driver::badCluster(UDWORD cluster)
{
    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) )
    {
        return false;
    }

    return (getFATEntry(cluster) == FATENT_BAD);
}

void fat_driver::readCluster(UDWORD cluster)
{
    UQWORD nclus;

    if( (cluster < 2) || (cluster > (_fi.nclusters + 1)) ) return;

    if(!_datainit || _rootpage)
    {
        nclus = _fi.nclusters - cluster + 2;
        if(nclus > _clusperdata) nclus = _clusperdata;
        if(_h->readData(clutosec(cluster), static_cast<UWORD>(nclus * _fi.secsperclu)))
        {
            _ccur = cluster;
            _ccurbase = cluster;
            _offsec = 0;
            _datainit = true;
            _rootpage = false;
        }
        return;
    }

    if( (cluster >= _ccurbase) && (cluster < (_ccurbase + _clusperdata)) )
    {
        _ccur = cluster;
        _offsec = static_cast<UWORD>(_fi.secsperclu * (cluster - _ccurbase));
    } else {
        nclus = _fi.nclusters - cluster + 2;
        if(nclus > _clusperdata) nclus = _clusperdata;
        if(_h->readData(clutosec(cluster), static_cast<UWORD>(nclus * _fi.secsperclu)))
        {
            _ccur = cluster;
            _ccurbase = cluster;
            _offsec = 0;
        }
    }
}

bool fat_driver::dirCluster(void)
{
    if(getUQWORD(0,0) != 0x202020202020202E) return false;
    if(getUQWORD(0,32) != 0x2020202020202E2E) return false;

    return true;
}

bool fat_driver::addVDir(void)
{
    UWORD clulow,cluhigh;
    UDWORD cluster;
    bool complete;
    UDWORD itr1,itr2;
    UWORD offset;

    std::vector<UDWORD> vtemp;

    clulow = getUWORD(0,0x1A);
    cluhigh = 0;
    if(_fi.fs == FS_FAT32) cluhigh = getUWORD(0,0x14);
    if(cluhigh)
    {
        cluster = (static_cast<UDWORD>(cluhigh) << 16) | static_cast<UDWORD>(clulow);
    } else {
        cluster = static_cast<UDWORD>(clulow);
    }

    if(cluster != _ccur) return false;

    complete = false;

    for(itr1 = 0; itr1 < _fi.secsperclu; itr1++)
    {
        offset = 0;
        for(itr2 = 0; itr2 < (_fi.secsize / 32); itr2++)
        {
            if(!getUBYTE(static_cast<UWORD>(itr1),offset))
            {
                complete = true;
                itr1 = _fi.secsperclu;
                break;
            }
            offset += 32;
        }
    }

    vtemp.push_back(_ccur);
    _vdirs.push_back(vtemp);
    _vdcomplete.push_back(complete);

    return true;
}

bool fat_driver::addVDirCluster(UWORD vdirid)
{
    UDWORD itr1,itr2;
    UWORD offset;
    bool complete;

    if(vdirid >= _vdirs.size()) return false;
    if(_vdcomplete[vdirid]) return false;

    _vdirs[vdirid].push_back(_ccur);

    complete = false;

    for(itr1 = 0; itr1 < _fi.secsperclu; itr1++)
    {
        offset = 0;
        for(itr2 = 0; itr2 < (_fi.secsize / 32); itr2++)
        {
            if(!getUBYTE(static_cast<UWORD>(itr1),offset))
            {
                complete = true;
                itr1 = _fi.secsperclu;
                break;
            }
            offset += 32;
        }
    }

    _vdcomplete[vdirid] = complete;

    return true;
}

void fat_driver::_fillVDirEntry(fatdirentry_info &fdi, UWORD idx)
{
    fdi.valid = true;
    fdi.name = "%V" + std::to_string(idx + 1);
    fdi.lfname.clear();
    fdi.deleted = false;
    fdi.accdate.day = 1;
    fdi.accdate.month = 1;
    fdi.accdate.year = 1980;
    fdi.moddate.day = 1;
    fdi.moddate.month = 1;
    fdi.moddate.year = 1980;
    fdi.modtime.second = 0;
    fdi.modtime.minute = 0;
    fdi.modtime.hour = 0;
    fdi.crtdate.day = 1;
    fdi.crtdate.month = 1;
    fdi.crtdate.year = 1980;
    fdi.crttime.second = 0;
    fdi.crttime.minute = 0;
    fdi.crttime.hour = 0;
    fdi.arch = false;
    fdi.badclu = false;
    fdi.cluster = _vdirs[idx][0];
    fdi.device = false;
    fdi.dir = true;
    fdi.freeclu = true;
    fdi.hidden = false;
    fdi.nols = 0;
    fdi.lfn = false;
    fdi.readonly = false;
    fdi.size = 0;
    fdi.system = false;
    fdi.ucpage = 0;
    fdi.volume = false;
}

bool fat_driver::getDirEntry(fatdirentry_info &fdi)
{
    UDWORD entsperclu = 16 * _fi.secsperclu;
    UDWORD rsector;
    UWORD offset;

    UBYTE first;
    UBYTE attribs;
    BYTE c,c2;
    UWORD uw1,uw2,uw3,uw4,uw5;
    UWORD clulow,cluhigh;
    time_info crttime;
    date_info crtdate;
    date_info accdate;
    time_info modtime;
    date_info moddate;
    bool prevdir = false;
    std::string nametemp;

    if(_root && _vdirlist)
    {
        if(_vdiridx >= _vdirs.size())
        {
            _vdirlist = false;
            _vdiridx = 0;
            return false;
        } else {
            _fillVDirEntry(fdi, _vdiridx);
            _vdiridx++;
            return true;
        }
    }

    bool isFat1216Root = ((_fi.fs != FS_FAT32) && _root);

    if(!isFat1216Root)
    {
        rsector = _curidx / 16;
        offset = static_cast<UWORD>((_curidx % 16) * 32);
        if(_ccur != _ccurdirch) readCluster(_ccurdirch);
    } else {
        UDWORD entsPerPage = static_cast<UDWORD>(_hi.datablocks) * 16;
        UDWORD pageIdx = _curidx % entsPerPage;
        rsector = pageIdx / 16;
        offset = static_cast<UWORD>((pageIdx % 16) * 32);

        UDWORD sectorsToRead = _hi.datablocks;
        UDWORD startSec = _sroot + (_currootpage * _hi.datablocks);
        UDWORD totalRootSecs = ((_fi.nrootents * 32) + _hi.blocksize - 1) / _hi.blocksize;
        UDWORD remSecs = totalRootSecs - (_currootpage * _hi.datablocks);
        if(remSecs < sectorsToRead) sectorsToRead = remSecs;

        _h->readData(startSec, static_cast<UWORD>(sectorsToRead));
        _rootpage = true;
    }

    fdi.name.clear();
    fdi.valid = true;
    fdi.badclu = false;

    first = getUBYTE(static_cast<UWORD>(rsector),offset);

    if(!first)
    {
        _curidx = 0;
        _currootpage = 0;
        _ccurdirch = _ccurdir;
        if(!_vdirs.empty() && _root)
        {
            _fillVDirEntry(fdi, 0);
            _vdirlist = true;
            _vdiridx = 1;
            return true;
        } else {
            return false;
        }
    }

    attribs = getUBYTE(static_cast<UWORD>(rsector),offset + 0x0B);
    if(attribs == 0x0F)
    {
        fdi.lfn = true;

        if( (first == 0xE5) || (first == 0x05) )
        {
            fdi.name.push_back('?');
            fdi.deleted = true;
        } else {
            fdi.deleted = false;
        }

        fdi.ucpage = getUBYTE(static_cast<UWORD>(rsector),offset + 0x02);

        if(fdi.ucpage != 0x00)
        {
            fdi.name += "UNICODE";
            if(_lfname.empty()) _lfname = "UNICODE";
        } else {
            uw2 = 0x01;
            for(uw1 = 0; uw1 < 5; uw1++)
            {
                c = getBYTE(static_cast<UWORD>(rsector),offset + uw2);
                if( (static_cast<UBYTE>(c) >= 32) && (static_cast<UBYTE>(c) <= 128) ) fdi.name.push_back(c);
                uw2 += 2;
            }
            uw2 = 0x0E;
            for(uw1 = 0; uw1 < 6; uw1++)
            {
                c = getBYTE(static_cast<UWORD>(rsector),offset + uw2);
                if( (static_cast<UBYTE>(c) >= 32) && (static_cast<UBYTE>(c) <= 128) ) fdi.name.push_back(c);
                uw2 += 2;
            }
            uw2 = 0x1C;
            for(uw1 = 0; uw1 < 2; uw1++)
            {
                c = getBYTE(static_cast<UWORD>(rsector),offset + uw2);
                if( (static_cast<UBYTE>(c) >= 32) && (static_cast<UBYTE>(c) <= 128) ) fdi.name.push_back(c);
                uw2 += 2;
            }
            if(!fdi.name.empty() && (fdi.name[0] != '?'))
            {
                _lfname.insert(0,fdi.name);
            } else if(fdi.name.size() > 1) {
                nametemp = fdi.name;
                nametemp.erase(0,1);
                _lfname.insert(0,nametemp);
            }
        }
    } else {
        fdi.lfn = false;

        if( (first == 0xE5) || (first == 0x05) )
        {
            fdi.name.push_back('?');
            fdi.deleted = true;
            uw1 = 1;
        } else {
            fdi.deleted = false;
            uw1 = 0;
        }

        fdi.lfname = _lfname;

        if(!fdi.lfname.empty())
        {
            if(fdi.deleted) fdi.lfname.insert(0,"?");
        }

        _lfname.clear();

        c = getBYTE(static_cast<UWORD>(rsector),offset + uw1);
        c2 = getBYTE(static_cast<UWORD>(rsector),offset + uw1 + 1);
        if((c == '.') && (_curidx < 2))
        {
            if(c2 == '.')
            {
                fdi.name = "..";
                prevdir = true;
            } else {
                fdi.name = ".";
            }
        } else {
            for(; uw1 < 8; uw1++)
            {
                c = getBYTE(static_cast<UWORD>(rsector),offset + uw1);
                if(c == ' ') break;
                if(_validChar(c))
                {
                    fdi.name.push_back(c);
                } else {
                    fdi.name = "INVALID";
                    break;
                }
            }
        }

        fdi.readonly = ((attribs & 0x01) != 0);
        fdi.hidden   = ((attribs & 0x02) != 0);
        fdi.system   = ((attribs & 0x04) != 0);
        fdi.volume   = ((attribs & 0x08) != 0);
        fdi.dir      = ((attribs & 0x10) != 0);
        fdi.arch     = ((attribs & 0x20) != 0);
        fdi.device   = ((attribs & 0x30) != 0);

        if(!fdi.dir)
        {
            fdi.name.push_back('.');
            for(uw1 = 8; uw1 < 11; uw1++)
            {
                c = getBYTE(static_cast<UWORD>(rsector),offset + uw1);
                if(c == ' ') break;
                if(_validChar(c))
                {
                    fdi.name.push_back(c);
                } else {
                    fdi.name = "INVALID";
                    break;
                }
            }
            if(!fdi.name.empty() && (fdi.name[fdi.name.size()-1] == '.')) fdi.name.pop_back();
        }

        uw1 = getUWORD(static_cast<UWORD>(rsector),offset + 0x0E);
        uw2 = getUWORD(static_cast<UWORD>(rsector),offset + 0x10);
        uw3 = getUWORD(static_cast<UWORD>(rsector),offset + 0x12);
        uw4 = getUWORD(static_cast<UWORD>(rsector),offset + 0x16);
        uw5 = getUWORD(static_cast<UWORD>(rsector),offset + 0x18);

        crttime.hour   = static_cast<UBYTE>((uw1 & 0xF800) >> 11);
        crttime.minute = static_cast<UBYTE>((uw1 & 0x07E0) >> 5);
        crttime.second = static_cast<UBYTE>((uw1 & 0x001F) * 2);
        crtdate.year   = ((uw2 & 0xFE00) >> 9) + 1980;
        crtdate.month  = static_cast<UBYTE>((uw2 & 0x01E0) >> 5);
        crtdate.day    = static_cast<UBYTE>(uw2 & 0x001F);

        accdate.year   = ((uw3 & 0xFE00) >> 9) + 1980;
        accdate.month  = static_cast<UBYTE>((uw3 & 0x01E0) >> 5);
        accdate.day    = static_cast<UBYTE>(uw3 & 0x001F);

        modtime.hour   = static_cast<UBYTE>((uw4 & 0xF800) >> 11);
        modtime.minute = static_cast<UBYTE>((uw4 & 0x07E0) >> 5);
        modtime.second = static_cast<UBYTE>((uw4 & 0x001F) * 2);
        moddate.year   = ((uw5 & 0xFE00) >> 9) + 1980;
        moddate.month  = static_cast<UBYTE>((uw5 & 0x01E0) >> 5);
        moddate.day    = static_cast<UBYTE>(uw5 & 0x001F);

        if( (crttime.hour < 24) &&
            (crttime.minute < 60) &&
            (crttime.second < 60) &&
            (crtdate.month <= 12) &&
            (crtdate.day <= 31) &&
            (accdate.month <= 12) &&
            (accdate.day <= 31) &&
            (modtime.hour < 24) &&
            (modtime.minute < 60) &&
            (modtime.second < 60) &&
            (moddate.month <= 12) &&
            (moddate.day <= 31) )
        {
            fdi.crttime.hour   = crttime.hour;
            fdi.crttime.minute = crttime.minute;
            fdi.crttime.second = crttime.second;
            fdi.crtdate.year   = crtdate.year;
            fdi.crtdate.month  = crtdate.month;
            fdi.crtdate.day    = crtdate.day;
            fdi.accdate.year   = accdate.year;
            fdi.accdate.month  = accdate.month;
            fdi.accdate.day    = accdate.day;
            fdi.modtime.hour   = modtime.hour;
            fdi.modtime.minute = modtime.minute;
            fdi.modtime.second = modtime.second;
            fdi.moddate.year   = moddate.year;
            fdi.moddate.month  = moddate.month;
            fdi.moddate.day    = moddate.day;
        } else {
            fdi.crttime.hour   = 0;
            fdi.crttime.minute = 0;
            fdi.crttime.second = 0;
            fdi.crtdate.year   = 0;
            fdi.crtdate.month  = 0;
            fdi.crtdate.day    = 0;
            fdi.accdate.year   = 0;
            fdi.accdate.month  = 0;
            fdi.accdate.day    = 0;
            fdi.modtime.hour   = 0;
            fdi.modtime.minute = 0;
            fdi.modtime.second = 0;
            fdi.moddate.year   = 0;
            fdi.moddate.month  = 0;
            fdi.moddate.day    = 0;
        }

        clulow = getUWORD(static_cast<UWORD>(rsector),offset + 0x1A);
        cluhigh = 0;
        if(_fi.fs == FS_FAT32) cluhigh = getUWORD(static_cast<UWORD>(rsector),offset + 0x14);
        if(cluhigh)
        {
            fdi.cluster = (static_cast<UDWORD>(cluhigh) << 16) | static_cast<UDWORD>(clulow);
        } else {
            fdi.cluster = static_cast<UDWORD>(clulow);
        }

        if(!fdi.cluster && prevdir)
        {
            if(_fi.fs == FS_FAT32) fdi.cluster = _fi.rootclu32;
        }

        fdi.freeclu = freeCluster(fdi.cluster);
        fdi.size = getUDWORD(static_cast<UWORD>(rsector),offset + 0x1C);
        if(fdi.size)
        {
            UDWORD secs = (fdi.size + 511) / 512;
            UWORD rem = static_cast<UWORD>(secs % _fi.secsperclu);
            fdi.nols = rem ? static_cast<UWORD>(_fi.secsperclu - rem) : 0;
        } else {
            fdi.nols = 0;
        }
    }

    _curidx++;

    if(!isFat1216Root)
    {
        if(_curidx == entsperclu)
        {
            _curidx = 0;
            _ccurdirch = getFATEntry(_ccurdirch);
            if(_ccurdirch == FATENT_END)
            {
                fdi.badclu = false;
                _ccurdirch = _ccurdir;
                return false;
            }
            if(_ccurdirch == FATENT_BAD)
            {
                fdi.badclu = true;
                _ccurdirch = _ccurdir;
                return false;
            }
        }
        readCluster(_ccur);
    } else {
        if(_curidx >= _fi.nrootents)
        {
            _curidx = 0;
            _currootpage = 0;
            return false;
        }
        UDWORD entsPerPage = static_cast<UDWORD>(_hi.datablocks) * 16;
        if((_curidx % entsPerPage) == 0)
        {
            _currootpage++;
            if(_currootpage >= _nrootpages)
            {
                _curidx = 0;
                _currootpage = 0;
                return false;
            }
        }
    }

    return true;
}

bool fat_driver::openRoot(void)
{
    if(_fi.fs == FS_FAT32)
    {
        _ccurdir = _fi.rootclu32;
        _ccurdirch = _ccurdir;
    } else {
        _ccurdir = 0;
        _ccurdirch = 0;
    }
    _curidx = 0;
    _currootpage = 0;
    _offsec = 0;

    _root = true;
    _vdiropen = false;
    _vdirlist = false;
    _vdiridx = 0;

    return true;
}

bool fat_driver::openDir(std::string &name)
{
    fatdirentry_info fdi;
    UWORD clulow,cluhigh;
    UDWORD cluster;
    std::string namecaps = name;
    bool nameok;
    UDWORD ccurtmp = _ccur;
    bool roottmp = _root;

    if(namecaps.size() <= 12) validName(namecaps);

    while(getDirEntry(fdi))
    {
        if(fdi.dir && !fdi.deleted && !fdi.lfn)
        {
            nameok = false;

            if(!fdi.lfname.empty() && (fdi.lfname == name))
            {
                nameok = true;
                name = fdi.name;
            }
            else if((fdi.name == name) || (fdi.name == namecaps))
            {
                nameok = true;
            }

            if(nameok)
            {
                bool wasVDirList = (_root && _vdirlist);
                readCluster(fdi.cluster);
                if(wasVDirList) _vdiropen = true;
                _root = false;
                _vdirlist = false;

                clulow = getUWORD(0,0x1A);
                cluhigh = 0;
                if(_fi.fs == FS_FAT32) cluhigh = getUWORD(0,0x14);
                if(cluhigh)
                {
                    cluster = (static_cast<UDWORD>(cluhigh) << 16) | static_cast<UDWORD>(clulow);
                } else {
                    cluster = static_cast<UDWORD>(clulow);
                }
                if(cluster != fdi.cluster)
                {
                    _lasterror = FATERR_INVDIR;
                    readCluster(ccurtmp);
                    _root = roottmp;
                    _vdiropen = false;
                    return false;
                }
                _ccurdir = cluster;
                _ccurdirch = _ccurdir;
                _curidx = 0;

                clulow = getUWORD(0,0x20 + 0x1A);
                cluhigh = 0;
                if(_fi.fs == FS_FAT32) cluhigh = getUWORD(0,0x20 + 0x14);
                if(cluhigh)
                {
                    cluster = (static_cast<UDWORD>(cluhigh) << 16) | static_cast<UDWORD>(clulow);
                } else {
                    cluster = static_cast<UDWORD>(clulow);
                }
                _cprevdir = cluster;

                if(!wasVDirList)
                {
                    readCluster(ccurtmp);
                }

                return true;
            }
        }
    }

    return false;
}

void fat_driver::saveDir(void)
{
    _roottmp = _root;
    _ccurdirtmp = _ccurdir;
    _ccurdirchtmp = _ccurdirch;
    _curidxtmp = _curidx;
    _cprevdirtmp = _cprevdir;
}

void fat_driver::restoreDir(void)
{
    _root = _roottmp;
    _ccurdir = _ccurdirtmp;
    _ccurdirch = _ccurdirchtmp;
    _curidx = _curidxtmp;
    _cprevdir = _cprevdirtmp;
}

void fat_driver::resetDir(void)
{
    _curidx = 0;
    _currootpage = 0;
    _vdirlist = false;
    _vdiridx = 0;
    _lfname.clear();
}

bool fat_driver::openPrev(void)
{
    UWORD clulow,cluhigh;
    UDWORD cluster;

    if(_vdiropen)
    {
        openRoot();
        _vdiropen = false;
        return true;
    }

    if(_root) return false;

    if(!_cprevdir)
    {
        openRoot();
    } else {
        readCluster(_cprevdir);
        clulow = getUWORD(0,0x1A);
        cluhigh = 0;
        if(_fi.fs == FS_FAT32) cluhigh = getUWORD(0,0x14);
        if(cluhigh)
        {
            cluster = (static_cast<UDWORD>(cluhigh) << 16) | static_cast<UDWORD>(clulow);
        } else {
            cluster = static_cast<UDWORD>(clulow);
        }
        if(cluster != _cprevdir)
        {
            _lasterror = FATERR_INVDIR;
            return false;
        }
        _ccurdir = _cprevdir;
        _ccurdirch = _ccurdir;
        _curidx = 0;
        clulow = getUWORD(0,0x20 + 0x1A);
        cluhigh = 0;
        if(_fi.fs == FS_FAT32) cluhigh = getUWORD(0,0x20 + 0x14);
        if(cluhigh)
        {
            cluster = (static_cast<UDWORD>(cluhigh) << 16) | static_cast<UDWORD>(clulow);
        } else {
            cluster = static_cast<UDWORD>(clulow);
        }
        _cprevdir = cluster;
        readCluster(_ccur);
    }

    return true;
}

BYTE fat_driver::getBYTE(UWORD rsector,UWORD offset)
{
    BYTE ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getBYTE(GT_DATA,rsector,offset);

    return ret;
}

UBYTE fat_driver::getUBYTE(UWORD rsector,UWORD offset)
{
    UBYTE ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getUBYTE(GT_DATA,rsector,offset);

    return ret;
}

WORD fat_driver::getWORD(UWORD rsector,UWORD offset)
{
    WORD ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getWORD(GT_DATA,rsector,offset);

    return ret;
}

UWORD fat_driver::getUWORD(UWORD rsector,UWORD offset)
{
    UWORD ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getUWORD(GT_DATA,rsector,offset);

    return ret;
}

DWORD fat_driver::getDWORD(UWORD rsector,UWORD offset)
{
    DWORD ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getDWORD(GT_DATA,rsector,offset);

    return ret;
}

UDWORD fat_driver::getUDWORD(UWORD rsector,UWORD offset)
{
    UDWORD ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getUDWORD(GT_DATA,rsector,offset);

    return ret;
}

QWORD fat_driver::getQWORD(UWORD rsector,UWORD offset)
{
    QWORD ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getQWORD(GT_DATA,rsector,offset);

    return ret;
}

UQWORD fat_driver::getUQWORD(UWORD rsector,UWORD offset)
{
    UQWORD ret = 0x00;
    UWORD maxsec = _rootpage ? _hi.datablocks : _fi.secsperclu;

    if(rsector >= maxsec) return ret;

    rsector += _offsec;
    ret = _h->getUQWORD(GT_DATA,rsector,offset);

    return ret;
}

void fat_driver::writeToFile(UWORD rsector,UWORD nbytes,int hfile)
{
    rsector += _offsec;
    _h->writeToFile(WRF_DATA,rsector,nbytes,hfile);
}
