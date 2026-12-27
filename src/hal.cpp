/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: hal.cpp
 *  Ermöglicht den Zugriff auf Datenträger über block devices oder physikalische Datenträger-Abbilddateien auf
 *  Sektorebene.
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizenz, siehe license.txt
 *
 ***************************************************************************************************************/

#include        "include/hal.h"



/////////////////////////////////////////////// Fehlerfunktionen ////////////////////////////////////////////////
//
// Gibt Fehlercode des letzten Fehlers zurück
UWORD hal::getLastError(void)
{
    return _lasterror;
}

// Gibt Funktionsname zurück, in der der letzte Fehler aufgetreten ist
std::string hal::getLastErrorFunc(void)
{
    return _lasterrorfunc;
}

// Setzt _lasterror zurück auf ERR_OK
void hal::resetLastError(void)
{
    _lasterror = ERR_OK;
    _lasterrorfunc.clear();
}
////////////////////////////////////////////////////////////////////////////////////////////////////////////////



/////////////////////////////////////////////// Initialisierungsfunktionen /////////////////////////////////////
// Fehler:
// #HALERR_MEMORY - Fehler beim Reservieren der Pufferspeicher
// #HALERR_OPENDEVS - /dev/ konnte nicht geöffnet werden
// #HALERR_NODEVS - in /dev/ wurden keine Einträge für block devices gefunden
// Abruf von Fehlercodes über getLastError()
hal::hal(void)
{
    _lasterror = ERR_OK;
    _lasterrorfunc.clear();
    _deviceidx = 0;
    _bef = false;
    _readerror = false;
    _pages = MAP_FAILED;
    _data = MAP_FAILED;

    for(UBYTE i = 0; i < PAGES; i++)
    {
        _pageused[i] = false;
    }

    // Initialisiert structs
    _inithi();
    _initsi();
    _initdi();
    _initpi();

    // Erzeugt Liste der block devices
    _initdevices();

    // Reserviert Speicher für _data und _pages
    _data = mmap(nullptr,((_hi.blocksize*_hi.datablocks)+7),PROT_READ | PROT_WRITE,MAP_PRIVATE | MAP_ANONYMOUS,-1,0);
    _pages = mmap(nullptr,((_hi.blocksize+7)*_hi.pages),PROT_READ | PROT_WRITE,MAP_PRIVATE | MAP_ANONYMOUS,-1,0);

    if( (_data == MAP_FAILED) || (_pages == MAP_FAILED) )
    {
        _lasterror = HALERR_MEMORY;
        _lasterrorfunc = "hal()";
    }
}

// Initialisiert struct _hi (über Konstruktor)
void hal::_inithi(void)
{
    _hi.blocksize = HAL_BLOCK_SIZE;
    _hi.datablocks = DATA_BLOCKS;
    _hi.pages = PAGES;
}

// Initialisiert struct _si (über Konstruktor)
void hal::_initsi(void)
{
    _si.hndl = -1;
    _si.noaccess = false;
    _si.open = false;
    _si.partitionopen = false;
    _si.partition = 0;
    _si.volumeopen = false;
    _si.type = SRC_UNKNOWN;
    _si.offset = 0;
    _si.deviceid = 0;
    _si.dtype = DEVICE_UNKNOWN;
    _si.name = "UNKNOWN";
    _si.blockali = false;
    _si.fs = FS_UNKNOWN;
    _si.sizeb = 0;
    _si.sizekb = 0;
    _si.sizemb = 0;
    _si.sizegb = 0;
    _si.nblocks = 0;
    _si.cur_startblock = 0;
    _si.cur_nblocks = 0;
}

// Initialisiert struct _di (über Konstruktor)
void hal::_initdi(void)
{
    _di.noaccess = false;
    _di.deviceid = 0;
    _di.dtype = DEVICE_UNKNOWN;
    _di.name = "UNKNOWN";
    _di.blockali = false;
    _di.fs = FS_UNKNOWN;
    _di.sizeb = 0;
    _di.sizekb = 0;
    _di.sizemb = 0;
    _di.sizegb = 0;
    _di.nblocks = 0;
}

// Initialisiert struct _pi (über Konstruktor)
void hal::_initpi(void)
{
    for(int itr = 0; itr < 4; itr++)
    {
        _pi[itr].bootable = false;
        _pi[itr].hidden = false;
        _pi[itr].open = false;
        _pi[itr].type = 0x00;
        _pi[itr].typestring = "UNKNOWN";
        _pi[itr].startblock = 0;
        _pi[itr].nblocks = 0;
        _pi[itr].bootsector = false;
        _pi[itr].fs = FS_UNKNOWN;
    }
}

// Initialisiert Liste der block devices (über Konstruktor)
bool hal::_initdevices(void)
{
    DIR *devdir = NULL;
    dirent *devent = NULL;
    std::string device;

    devdir = opendir("/dev/");
    if(devdir == NULL)
    {
        _lasterror = HALERR_OPENDEVS;
        _lasterrorfunc = "_initdevices()";
        return false;
    }

    _devices.clear();

    while((devent = readdir(devdir)) != NULL)
    {
        if(devent->d_type == DT_BLK)
        {
            if(strncmp(devent->d_name, "loop", 4) == 0) continue;
            device = "/dev/";
            device += devent->d_name;
            _devices.push_back(device);
        }
    }

    closedir(devdir);
    std::sort(_devices.begin(),_devices.end());

    if(_devices.empty())
    {
        _lasterror = HALERR_NODEVS;
        _lasterrorfunc = "_initdevices()";
        return false;
    }

    return true;
}
////////////////////////////////////////////////////////////////////////////////////////////////////////////////



/////////////////////////////////////////////// Verwaltungsfunktionen //////////////////////////////////////////
// Identifiziert den Partitionstyp type eines MBR-Eintrags (Standard)
// und gibt eine Beschreibung als String in str und den Verborgenstatus
// in hidden zurück
void hal::_identType(UBYTE type,std::string &str,bool &hidden)
{
    str.clear();
    hidden = false;

    switch(type)
    {
        case 0x01: str = "FAT12 <= 16MB"; break;
        case 0x11: str = "FAT12 <= 16MB"; hidden = true; break;
        case 0x12: str = "OEM-Partition"; hidden = true; break;
        case 0x04: str = "FAT16 <= 32MB"; break;
        case 0x14: str = "FAT16 <= 32MB"; hidden = true; break;
        case 0x05: str = "Ext. Partition"; break;
        case 0x06: str = "FAT16 > 32MB"; break;
        case 0x16: str = "FAT16 > 32MB"; hidden = true; break;
        case 0x07: str = "NTFS"; break;
        case 0x17: str = "NTFS"; hidden = true; break;
        case 0x0B: str = "FAT32 CHS"; break;
        case 0x1B: str = "FAT32 CHS"; hidden = true; break;
        case 0x0C: str = "FAT32 LBA"; break;
        case 0x1C: str = "FAT32 LBA"; hidden = true; break;
        case 0x0E: str = "FAT16 LBA"; break;
        case 0x1E: str = "FAT16 LBA"; hidden = true; break;
        case 0x0F: str = "Ext. Partition LBA"; break;
        case 0x27: str = "Windows RE"; hidden = true; break;
        case 0x42: str = "Dyn. Devices"; break;
        case 0x75: str = "IBM GPFS"; break;
        case 0x82: str = "Linux Swap"; break;
        case 0x83: str = "Linux Native"; break;
        case 0x84: str = "Intel Rapid Start"; hidden = true; break;
        case 0x8E: str = "Linux LVM"; break;
        case 0xA5: str = "Free BSD"; break;
        case 0xA6: str = "Open BSD"; break;
        case 0xA9: str = "Net BSD"; break;
        case 0xAF: str = "macOS"; break;
        case 0xBF: str = "Solaris"; break;
        case 0xEB: str = "BeOS"; break;
        case 0xEE: str = "UEFI GPT"; hidden = true; break;
        case 0xEF: str = "UEFI ESP"; hidden = true; break;
        case 0xFD: str = "UEFI ESP"; hidden = true; break;
        default:   str = "Unknown"; break;
    }
}

// Prüft, ob Zeichen c im ASCII-Bereich 32-127 liegt
bool hal::_bASCII(UBYTE c)
{
    return (c > 31) && (c < 128);
}

// Identifiziert das Dateisystem/Bootsektor in Page page
// und gibt den Dateisystemtyp zurück
// Dateisysteme: FAT12/16/32, exFAT, NTFS, EXT (v0.9.3b)
UBYTE hal::_identBoot(UBYTE page)
{
    UBYTE fs = FS_UNKNOWN;

    if( (getBYTE(GT_PAGE,page,0x36) == 'F') &&
        (getBYTE(GT_PAGE,page,0x37) == 'A') &&
        (getBYTE(GT_PAGE,page,0x38) == 'T') &&
        (getBYTE(GT_PAGE,page,0x39) == '1') )
    {
        if(getBYTE(GT_PAGE,page,0x3A) == '2') fs = FS_FAT12;
        if(getBYTE(GT_PAGE,page,0x3A) == '6') fs = FS_FAT16;
    }
    if( (getBYTE(GT_PAGE,page,0x52) == 'F') &&
        (getBYTE(GT_PAGE,page,0x53) == 'A') &&
        (getBYTE(GT_PAGE,page,0x54) == 'T') &&
        (getBYTE(GT_PAGE,page,0x55) == '3') &&
        (getBYTE(GT_PAGE,page,0x56) == '2') )
    {
        fs = FS_FAT32;
    }
    if( (getBYTE(GT_PAGE,page,0x03) == 'E') &&
        (getBYTE(GT_PAGE,page,0x04) == 'X') &&
        (getBYTE(GT_PAGE,page,0x05) == 'F') &&
        (getBYTE(GT_PAGE,page,0x06) == 'A') &&
        (getBYTE(GT_PAGE,page,0x07) == 'T') &&
        (getBYTE(GT_PAGE,page,0x08) == ' ') &&
        (getBYTE(GT_PAGE,page,0x09) == ' ') &&
        (getBYTE(GT_PAGE,page,0x0A) == ' ') )
    {
        fs = FS_EXFAT;
    }
    if( (getBYTE(GT_PAGE,page,0x03) == 'N') &&
        (getBYTE(GT_PAGE,page,0x04) == 'T') &&
        (getBYTE(GT_PAGE,page,0x05) == 'F') &&
        (getBYTE(GT_PAGE,page,0x06) == 'S') &&
        (getBYTE(GT_PAGE,page,0x07) == ' ') &&
        (getBYTE(GT_PAGE,page,0x08) == ' ') &&
        (getBYTE(GT_PAGE,page,0x09) == ' ') &&
        (getBYTE(GT_PAGE,page,0x0A) == ' ') )
    {
        fs = FS_NTFS;
    }
    if( (getUBYTE(GT_PAGE,page,0x38) == 0x53) &&
        (getUBYTE(GT_PAGE,page,0x39) == 0xEF) )
    {
        fs = FS_EXT;
    }

    return fs;
}

// Prüft Partitionsgröße der Partition beginnend in startblock mit der Größe nblocks
// false = Partition größer als Datenquelle oder leer
bool hal::_checkPartition(UDWORD startblock,UDWORD nblocks)
{
    if(nblocks == 0) return false;
    return ((UQWORD)startblock + (UQWORD)nblocks) <= _si.nblocks;
}

// Liest exakt 'expected' Bytes und nullt 'zeroPad' Bytes (inkl. evtl. fehlender Restbytes)
bool hal::_readExact(int fd, UBYTE *buf, size_t expected, size_t zeroPad)
{
    size_t total = 0;
    while(total < expected)
    {
        ssize_t r = read(fd, buf + total, expected - total);
        if(r < 0)
        {
            return false;
        }
        if(r == 0)
        {
            // Dateiende früher erreicht als erwartet -> Rest sauberes 0x00-Padding
            break;
        }
        total += static_cast<size_t>(r);
    }

    if(total < expected + zeroPad)
    {
        memset(buf + total, 0x00, (expected + zeroPad) - total);
    }

    return true;
}

// Analysiert Sektor 0 (und ggf. Sektor 2 für EXT) einer geöffneten Quelle auf Volume vs. MBR
bool hal::_parseSourceLayout(bool rejectUnknown)
{
    if(_si.nblocks == 0)
    {
        _lasterror = rejectUnknown ? HALERR_INVALIDIMAGE : HALERR_INVALIDDEVICE;
        closeSource();
        return false;
    }

    if(!readPage(0,0))
    {
        _lasterror = HALERR_READ;
        closeSource();
        return false;
    }

    _si.fs = FS_UNKNOWN;
    _si.dtype = DEVICE_UNKNOWN;

    // 1. Prüfung: Liegt direkt auf Sektor 0 ein bekanntes Dateisystem (Volume)?
    UBYTE bootFs = _identBoot(0);
    if(bootFs != FS_UNKNOWN)
    {
        _si.dtype = DEVICE_VOLUME;
        _si.fs = bootFs;
        return true;
    }

    // 2. Prüfung: Bootsektor-Signatur 0x55AA auf Sektor 0 vorhanden?
    if( (getUBYTE(GT_PAGE,0,510) == 0x55) && (getUBYTE(GT_PAGE,0,511) == 0xAA) )
    {
        // Prüfung auf gültige MBR-Partitionstabelle (Bootflags 0x00 oder 0x80)
        if( ((getUBYTE(GT_PAGE,0,0x1BE) == 0x00) || (getUBYTE(GT_PAGE,0,0x1BE) == 0x80)) &&
            ((getUBYTE(GT_PAGE,0,0x1CE) == 0x00) || (getUBYTE(GT_PAGE,0,0x1CE) == 0x80)) &&
            ((getUBYTE(GT_PAGE,0,0x1DE) == 0x00) || (getUBYTE(GT_PAGE,0,0x1DE) == 0x80)) &&
            ((getUBYTE(GT_PAGE,0,0x1EE) == 0x00) || (getUBYTE(GT_PAGE,0,0x1EE) == 0x80)) )
        {
            _si.dtype = DEVICE_PARTS;

            for(int i = 0; i < 4; i++)
            {
                UWORD base = static_cast<UWORD>(0x1BE + (i * 16));
                _pi[i].bootable = (getUBYTE(GT_PAGE,0,base) == 0x80);
                _pi[i].open = false;
                _pi[i].type = getUBYTE(GT_PAGE,0,base + 0x04);
                _identType(_pi[i].type,_pi[i].typestring,_pi[i].hidden);
                _pi[i].startblock = getUDWORD(GT_PAGE,0,base + 0x08);
                _pi[i].nblocks = getUDWORD(GT_PAGE,0,base + 0x0C);
                _pi[i].fs = FS_UNKNOWN;
                _pi[i].bootsector = false;

                if(_pi[i].type != 0x00)
                {
                    if(!_checkPartition(_pi[i].startblock,_pi[i].nblocks))
                    {
                        _lasterror = HALERR_INVALIDPART;
                        closeSource();
                        return false;
                    }

                    if(!readPage(_pi[i].startblock,1))
                    {
                        _lasterror = HALERR_READ;
                        closeSource();
                        return false;
                    }

                    _pi[i].fs = _identBoot(1);
                    if((_pi[i].fs == FS_UNKNOWN) && (_pi[i].nblocks > 2))
                    {
                        if(!readPage(_pi[i].startblock + 2,1))
                        {
                            _lasterror = HALERR_READ;
                            closeSource();
                            return false;
                        }
                        _pi[i].fs = _identBoot(1);
                    }

                    _pi[i].bootsector = (_pi[i].fs != FS_UNKNOWN);
                }
            }
            return true;
        }
    }

    // 3. Prüfung: EXT-Superblock liegt in Sektor 2 (Offset 1024) und hat keine 0x55AA-Signatur in Sektor 0
    if(_si.nblocks > 2)
    {
        if(!readPage(2,1))
        {
            _lasterror = HALERR_READ;
            closeSource();
            return false;
        }
        _si.fs = _identBoot(1);
        if(_si.fs != FS_UNKNOWN)
        {
            _si.dtype = DEVICE_VOLUME;
            return true;
        }
    }

    if(rejectUnknown)
    {
        _lasterror = HALERR_INVALIDIMAGE;
        closeSource();
        return false;
    }

    _si.dtype = DEVICE_UNKNOWN;
    return true;
}

// Return absolute block number of block
UQWORD hal::_abs(UQWORD block)
{
    return (block + _si.cur_startblock);
}

// Return byte offset of block
UQWORD hal::_off(UQWORD block)
{
    return ((block * _hi.blocksize) + _si.offset);
}

// Return block number at offset absoff
UQWORD hal::relblock(UQWORD absoff)
{
    return (absoff / _hi.blocksize);
}

// Return number of remaining bytes in block at offset absoff
UQWORD hal::reloff(UQWORD absoff)
{
    return (absoff % _hi.blocksize);
}

// Gibt Formatstatus (Big-Endian-Format) zurück
// true = BEF, false = LEF
bool hal::getBEF(void)
{
    return _bef;
}

// Setzt Formatstatus (Big-Endian-Format)
// true = BEF, false = LEF
void hal::setBEF(bool bef)
{
    _bef = bef;
}

// Gibt Infos zur HAL in hi zurück
void hal::getHalInfo(hal_info &hi)
{
    hi.blocksize = _hi.blocksize;
    hi.datablocks = _hi.datablocks;
    hi.pages = _hi.pages;
}

// Gibt Infos zur Datenquelle in si zurück
// Fehler:
// HALERR_SRCCLOSED = Keine Datenquelle geöffnet
bool hal::getSourceInfo(source_info &si)
{
    _lasterrorfunc = "getSourceInfo()";
    if(!_si.open)
    {
        _lasterror = HALERR_SRCCLOSED;
        return false;
    }

    si = _si;
    return true;
}

// Gibt Infos zur Partition partition in pi zurück
// Fehler:
// HALERR_SRCCLOSED = Keine Datenquelle geöffnet
// HALERR_NOPARTS = Keine Disk mit MBR geöffnet
// HALERR_PARA1 = Ungültige Partitionsnummer
bool hal::getPartitionInfo(UBYTE partition,partition_info &pi)
{
    _lasterrorfunc = "getPartitionInfo()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(_si.dtype != DEVICE_PARTS) {_lasterror = HALERR_NOPARTS; return false;}
    if(partition > 3) {_lasterror = HALERR_PARA1; return false;}

    pi = _pi[partition];
    return true;
}

// Öffnet Partition partition
// Fehler:
// HALERR_SRCCLOSED = Keine Datenquelle geöffnet
// HALERR_NOPARTS = Keine Disk mit MBR geöffnet
// HALERR_PARA1 = Ungültige Partitionsnummer
// HALERR_PARTOPEN = Eine Partition ist bereits geöffnet
// HALERR_PARTUNUSED = Unbenutzte Partition
// HALERR_VOLUMEOPEN = Ein Volume ist bereits geöffnet
bool hal::openPartition(UBYTE partition)
{
    _lasterrorfunc = "openPartition()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(_si.dtype != DEVICE_PARTS) {_lasterror = HALERR_NOPARTS; return false;}
    if(partition > 3) {_lasterror = HALERR_PARA1; return false;}
    if(_si.partitionopen) {_lasterror = HALERR_PARTOPEN; return false;}
    if(_pi[partition].type == 0x00) {_lasterror = HALERR_PARTUNUSED; return false;}
    if(_si.volumeopen) {_lasterror = HALERR_VOLUMEOPEN; return false;}

    _lasterror = ERR_OK;
    _pi[partition].open = true;
    _si.partitionopen = true;
    _si.cur_startblock = _pi[partition].startblock;
    _si.cur_nblocks = _pi[partition].nblocks;
    _si.partition = partition;
    _si.fs = _pi[partition].fs;

    readPage(0,0);

    return true;
}

// Schließt aktuell geöffnete Partition
// Fehler:
// HALERR_SRCCLOSED = Keine Datenquelle geöffnet
// HALERR_NOPARTS = Datenquelle ist keine Disk mit MBR
// HALERR_PARTCLOSED = Keine Partition geöffnet
// HALERR_VOLUMEOPEN = Ein Volume ist bereits geöffnet
bool hal::closePartition(void)
{
    _lasterrorfunc = "closePartition()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(_si.dtype != DEVICE_PARTS) {_lasterror = HALERR_NOPARTS; return false;}
    if(!_si.partitionopen) {_lasterror = HALERR_PARTCLOSED; return false;}
    if(_si.volumeopen) {_lasterror = HALERR_VOLUMEOPEN; return false;}

    _lasterror = ERR_OK;
    _pi[_si.partition].open = false;
    _si.partitionopen = false;
    _si.cur_startblock = 0;
    _si.cur_nblocks = _si.nblocks;
    _si.fs = FS_UNKNOWN;

    readPage(0,0);

    return true;
}

// Öffnet gesamte(s) Disk/Image als Volume
// Fehler:
// HALERR_SRCCLOSED = Keine Datenquelle geöffnet
// HALERR_NOVOLUME = Datenquelle ist kein Volume
// HALERR_VOLUMEOPEN = Volume bereits geöffnet
// HALERR_PARTOPEN = Eine Partition ist bereits geöffnet
// HALERR_FSUNKNOWN = Es wurde kein unterstütztes Dateisystem erkannt
bool hal::openVolume(void)
{
    _lasterrorfunc = "openVolume()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(_si.dtype != DEVICE_VOLUME) {_lasterror = HALERR_NOVOLUME; return false;}
    if(_si.volumeopen) {_lasterror = HALERR_VOLUMEOPEN; return false;}
    if(_si.partitionopen) {_lasterror = HALERR_PARTOPEN; return false;}
    if(_si.fs == FS_UNKNOWN) {_lasterror = HALERR_FSUNKNOWN; return false;}

    _lasterror = ERR_OK;
    _si.volumeopen = true;
    _si.cur_startblock = 0;
    _si.cur_nblocks = _si.nblocks;

    readPage(0,0);

    return true;
}

// Schließt Volume
// Fehler:
// HALERR_SRCCLOSED = Keine Datenquelle geöffnet
// HALERR_NOVOLUME = Datenquelle ist kein Volume
// HALERR_VOLUMECLOSED = Kein Volume geöffnet
// HALERR_PARTOPEN = Eine Partition ist bereits geöffnet
bool hal::closeVolume(void)
{
    _lasterrorfunc = "closeVolume()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(_si.dtype != DEVICE_VOLUME) {_lasterror = HALERR_NOVOLUME; return false;}
    if(!_si.volumeopen) {_lasterror = HALERR_VOLUMECLOSED; return false;}
    if(_si.partitionopen) {_lasterror = HALERR_PARTOPEN; return false;}

    _lasterror = ERR_OK;
    _si.volumeopen = false;
    _si.cur_startblock = 0;
    _si.cur_nblocks = _si.nblocks;

    readPage(0,0);

    return true;
}

// Schließt Datenquelle (setzt _lasterror NICHT zurück, damit ein vorheriger Fehler abrufbar bleibt)
void hal::closeSource(void)
{
    if( (_si.hndl != -1) && _si.open )
    {
        close(_si.hndl);
    }
    _initsi();
    _initdi();
    _initpi();
}

// Öffnet Disk-Image in Datei filename an Offset offset
// Fehler:
// HALERR_SRCOPEN = Eine Datenquelle ist bereits geöffnet
// HALERR_OPENFILE = Datei konnte nicht geöffnet werden
// HALERR_PARA2 = Offset >= Dateigröße
// HALERR_READ = Lesefehler
// HALERR_INVALIDPART = Ungültige Partitionsgröße eines Eintrags bei MBR (disk)
// HALERR_INVALIDIMAGE = Kein gültiges Image/Dateisystem erkannt
bool hal::openImage(std::string filename,UQWORD offset)
{
    _lasterrorfunc = "openImage()";
    if(_si.open) {_lasterror = HALERR_SRCOPEN; return false;}

    _lasterror = ERR_OK;

    int fd = open(filename.c_str(),O_RDONLY);
    if(fd == -1) {_lasterror = HALERR_OPENFILE; return false;}

    off_t endpos = lseek(fd,0,SEEK_END);
    if(endpos < 0)
    {
        close(fd);
        _lasterror = HALERR_READ;
        return false;
    }

    UQWORD filesize = static_cast<UQWORD>(endpos);
    if(filesize <= offset)
    {
        close(fd);
        _lasterror = HALERR_PARA2;
        return false;
    }

    _si.hndl = fd;
    _si.open = true;
    _si.noaccess = false;
    _si.partitionopen = false;
    _si.volumeopen = false;
    _si.type = SRC_IMAGE;
    _si.offset = offset;
    _si.deviceid = 0;
    _si.name = filename;
    _si.sizeb = filesize - offset;
    _si.sizekb = _si.sizeb / 1024;
    _si.sizemb = _si.sizeb / 1048576;
    _si.sizegb = _si.sizeb / 1073741824;
    _si.nblocks = _si.sizeb / _hi.blocksize;
    _si.cur_startblock = 0;
    _si.cur_nblocks = _si.nblocks;
    _si.blockali = ((_si.sizeb % _hi.blocksize) == 0);

    return _parseSourceLayout(true);
}

// Setzt Index der Liste der block devices auf 0
// Fehler:
// HALERR_NODEVS = Keine block devices in der Liste
bool hal::beginDeviceList(void)
{
    _lasterrorfunc = "beginDeviceList()";
    if(_devices.empty()) {_lasterror = HALERR_NODEVS; return false;}

    _lasterror = ERR_OK;
    _deviceidx = 0;

    return true;
}

// Gibt Infos zum aktuellen block device aus der Liste der
// block devices in di zurück und inkrementiert den Listen-Index.
// Bei Rückgabe false gibt es keine weiteren Einträge in der Liste.
bool hal::getNextDevice(device_info &di)
{
    _lasterrorfunc = "getNextDevice()";
    if(_devices.empty()) return false;
    if(_deviceidx >= _devices.size()) return false;

    // Vorherigen Fehlerzustand löschen, damit fehlende Rechte bei einem Gerät nicht die restliche Liste blockieren
    _lasterror = ERR_OK;

    if(!openDevice(_deviceidx))
    {
        di.name = _devices[_deviceidx];
        di.deviceid = _deviceidx;
        di.noaccess = true;
        di.dtype = DEVICE_UNKNOWN;
        di.fs = FS_UNKNOWN;
        di.blockali = false;
        di.nblocks = 0;
        di.sizeb = 0;
        di.sizekb = 0;
        di.sizemb = 0;
        di.sizegb = 0;
        _lasterror = ERR_OK;
        _deviceidx++;
        return true;
    }

    di.name = _si.name;
    di.noaccess = false;
    di.blockali = _si.blockali;
    di.deviceid = _si.deviceid;
    di.dtype = _si.dtype;
    di.fs = _si.fs;
    di.nblocks = _si.nblocks;
    di.sizeb = _si.sizeb;
    di.sizemb = _si.sizemb;
    di.sizekb = _si.sizekb;
    di.sizegb = _si.sizegb;

    closeSource();
    _deviceidx++;

    return true;
}

// Öffnet block device mit ID deviceid
// Fehler:
// HALERR_SRCOPEN = Eine Datenquelle ist bereits geöffnet
// HALERR_PARA1 = Ungültige ID
// HALERR_OPENDEV = Device konnte nicht geöffnet werden
// HALERR_READ = Lesefehler
// HALERR_INVALIDPART = Ungültige Partitionsgröße eines Eintrags bei MBR (disk)
bool hal::openDevice(UBYTE deviceid)
{
    _lasterrorfunc = "openDevice()";
    if(_si.open) {_lasterror = HALERR_SRCOPEN; return false;}
    if(_devices.empty()) {_lasterror = HALERR_NODEVS; return false;}
    if(deviceid >= _devices.size()) {_lasterror = HALERR_PARA1; return false;}

    _lasterror = ERR_OK;

    int hndl = open(_devices[deviceid].c_str(),O_RDONLY);
    if(hndl == -1) {_lasterror = HALERR_OPENDEV; return false;}

    _si.open = true;
    _si.hndl = hndl;
    _si.noaccess = false;
    _si.partitionopen = false;
    _si.volumeopen = false;
    _si.type = SRC_DEVICE;
    _si.offset = 0;
    _si.deviceid = deviceid;
    _si.name = _devices[deviceid];

    if(ioctl(hndl,BLKGETSIZE64,&_si.sizeb) == -1)
    {
        _lasterror = HALERR_OPENDEVS;
        closeSource();
        return false;
    }

    _si.sizekb = _si.sizeb / 1024;
    _si.sizemb = _si.sizeb / 1048576;
    _si.sizegb = _si.sizeb / 1073741824;
    _si.nblocks = _si.sizeb / _hi.blocksize;
    _si.cur_startblock = 0;
    _si.cur_nblocks = _si.nblocks;
    _si.blockali = ((_si.sizeb % _hi.blocksize) == 0);

    return _parseSourceLayout(false);
}
////////////////////////////////////////////////////////////////////////////////////////////////////////////////



////////////////////////////////// Funktionen für Dateisystem-Treiber //////////////////////////////////////////
// Reserviert die nächste freie Page und gibt die ID in page zurück
// Rückgabe false: keine freien Pages mehr
bool hal::regPage(UBYTE &page)
{
    for(UBYTE i = 0; i < _hi.pages; i++)
    {
        if(!_pageused[i])
        {
            _pageused[i] = true;
            page = i;
            return true;
        }
    }
    return false;
}

// Gibt eine reservierte Page wieder frei
bool hal::freePage(UBYTE page)
{
    if(page >= _hi.pages) return false;
    _pageused[page] = false;
    return true;
}

// Liest Block block aus der Datenquelle in die Page page (Puffer pages)
// Bei Rückgabe false, Fehler über getLastError() und getLastErrorFunc() abrufen
bool hal::readPage(UQWORD block,UBYTE page)
{
    UBYTE *pageptr;

    _lasterrorfunc = "readPage()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if((_si.cur_nblocks == 0) || (block >= _si.cur_nblocks)) {_lasterror = HALERR_PARA1; return false;}
    if(page >= _hi.pages) {_lasterror = HALERR_PARA2; return false;}

    _lasterror = ERR_OK;
    pageptr = static_cast<UBYTE *>(_pages) + (page * (_hi.blocksize + 7));

    if(lseek(_si.hndl, static_cast<off_t>(_off(_abs(block))), SEEK_SET) == (off_t)-1)
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }

    bool isLastBlock = (block == (_si.cur_nblocks - 1));
    size_t toRead = isLastBlock ? _hi.blocksize : (_hi.blocksize + 7);
    size_t zeroPad = isLastBlock ? 7 : 0;

    if(!_readExact(_si.hndl, pageptr, toRead, zeroPad))
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }

    return true;
}

// Liest beginnend bei Block block nblocks Blöcke aus der Datenquelle
// in den Puffer data
// Bei Rückgabe false, Fehler über getLastError() und getLastErrorFunc() abrufen
bool hal::readData(UQWORD block,UWORD nblocks)
{
    UBYTE *dataptr;
    UQWORD absbyteoff;

    _lasterrorfunc = "readData()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if((_si.cur_nblocks == 0) || (block >= _si.cur_nblocks)) {_lasterror = HALERR_PARA1; return false;}
    if((nblocks == 0) || (nblocks > _hi.datablocks) || ((block + nblocks) > _si.cur_nblocks))
    {
        _lasterror = HALERR_PARA2;
        return false;
    }

    _lasterror = ERR_OK;
    absbyteoff = ((block + _si.cur_startblock) * _hi.blocksize) + _si.offset;
    dataptr = static_cast<UBYTE *>(_data);

    if(lseek(_si.hndl, static_cast<off_t>(absbyteoff), SEEK_SET) == (off_t)-1)
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }

    bool reachesEnd = ((block + nblocks) == _si.cur_nblocks);
    size_t dataBytes = static_cast<size_t>(_hi.blocksize) * nblocks;
    size_t toRead = reachesEnd ? dataBytes : (dataBytes + 7);
    size_t zeroPad = reachesEnd ? 7 : 0;

    if(!_readExact(_si.hndl, dataptr, toRead, zeroPad))
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }

    return true;
}

// Liest zwei Blockbereiche der gleichen Größe nblocks aus der Datenquelle in
// den Puffer data, Bereich 1 beginnend bei block1 und Bereich 2 beginnend
// bei block2
// Bei Rückgabe false, Fehler über getLastError() und getLastErrorFunc() abrufen
bool hal::readDataSplit(UQWORD block1,UQWORD block2,UWORD nblocks)
{
    UBYTE *dataptr1,*dataptr2;
    UQWORD absbyteoff1,absbyteoff2;

    _lasterrorfunc = "readDataSplit()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(_si.cur_nblocks == 0) {_lasterror = HALERR_PARA1; return false;}
    if((nblocks == 0) || (nblocks > (_hi.datablocks / 2))) {_lasterror = HALERR_PARA3; return false;}
    if((block1 >= _si.cur_nblocks) || (block2 >= _si.cur_nblocks)) {_lasterror = HALERR_PARA1; return false;}
    if(((block1 + nblocks) > _si.cur_nblocks) || ((block2 + nblocks) > _si.cur_nblocks))
    {
        _lasterror = HALERR_PARA2;
        return false;
    }

    _lasterror = ERR_OK;
    absbyteoff1 = ((block1 + _si.cur_startblock) * _hi.blocksize) + _si.offset;
    absbyteoff2 = ((block2 + _si.cur_startblock) * _hi.blocksize) + _si.offset;
    dataptr1 = static_cast<UBYTE *>(_data);
    dataptr2 = static_cast<UBYTE *>(_data) + (nblocks * _hi.blocksize);

    size_t dataBytes = static_cast<size_t>(_hi.blocksize) * nblocks;

    // Bereich 1 lesen
    if(lseek(_si.hndl, static_cast<off_t>(absbyteoff1), SEEK_SET) == (off_t)-1)
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }
    bool reachesEnd1 = ((block1 + nblocks) == _si.cur_nblocks);
    if(!_readExact(_si.hndl, dataptr1, reachesEnd1 ? dataBytes : (dataBytes + 7), reachesEnd1 ? 7 : 0))
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }

    // Bereich 2 lesen
    if(lseek(_si.hndl, static_cast<off_t>(absbyteoff2), SEEK_SET) == (off_t)-1)
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }
    bool reachesEnd2 = ((block2 + nblocks) == _si.cur_nblocks);
    if(!_readExact(_si.hndl, dataptr2, reachesEnd2 ? dataBytes : (dataBytes + 7), reachesEnd2 ? 7 : 0))
    {
        _lasterror = HALERR_READ;
        _readerror = true;
        return false;
    }

    return true;
}

// Vergleicht blockpage1 mit blockpage2
// type:
// CP_DD = Block (Puffer data) <-> Block (Puffer data)
// CP_DP = Block (Puffer data) <-> Page (Puffer pages)
// CP_PP = Page (Puffer pages) <-> Page (Puffer pages)
bool hal::compare(UBYTE type,UWORD blockpage1,UWORD blockpage2)
{
    UWORD itr;
    bool ok = false;

    _lasterrorfunc = "compare()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}

    if(type == CP_DD)
    {
        if( (blockpage1 >= _hi.datablocks) || (blockpage2 >= _hi.datablocks) ) {_lasterror = HALERR_PARA2; return false;}
        ok = true;
        for(itr = 0; itr < 64; itr++)
        {
            if( getUQWORD(GT_DATA,blockpage1,(itr*8)) != getUQWORD(GT_DATA,blockpage2,(itr*8)) ) {ok = false;}
        }
    }
    else if(type == CP_DP)
    {
        if( (blockpage1 >= _hi.datablocks) || (blockpage2 >= _hi.pages) ) {_lasterror = HALERR_PARA2; return false;}
        ok = true;
        for(itr = 0; itr < 64; itr++)
        {
            if( getUQWORD(GT_DATA,blockpage1,(itr*8)) != getUQWORD(GT_PAGE,blockpage2,(itr*8)) ) {ok = false;}
        }
    }
    else if(type == CP_PP)
    {
        if( (blockpage1 >= _hi.pages) || (blockpage2 >= _hi.pages) ) {_lasterror = HALERR_PARA2; return false;}
        ok = true;
        for(itr = 0; itr < 64; itr++)
        {
            if( getUQWORD(GT_PAGE,blockpage1,(itr*8)) != getUQWORD(GT_PAGE,blockpage2,(itr*8)) ) {ok = false;}
        }
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return false;
    }

    return ok;
}

// Liest integers an Offset offset in Block oder Page blockpage
// type:
// GT_DATA = Block (Puffer data)
// GT_PAGE = Page (Puffer pages)
BYTE hal::getBYTE(UBYTE type,UWORD blockpage,UWORD offset)
{
    BYTE ret = 0x00;
    BYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getBYTE()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<BYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        ret = *ptr;
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<BYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        ret = *ptr;
    }
    else
    {
        _lasterror = HALERR_PARA1;
    }

    return ret;
}

UBYTE hal::getUBYTE(UBYTE type,UWORD blockpage,UWORD offset)
{
    UBYTE ret = 0x00;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getUBYTE()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        ret = *ptr;
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        ret = *ptr;
    }
    else
    {
        _lasterror = HALERR_PARA1;
    }

    return ret;
}

WORD hal::getWORD(UBYTE type,UWORD blockpage,UWORD offset)
{
    WORD ret = 0x0000;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getWORD()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        memcpy(&ret, ptr, sizeof(WORD));
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        memcpy(&ret, ptr, sizeof(WORD));
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return ret;
    }

    if(_bef) ret = bswap_16(ret);

    return ret;
}

UWORD hal::getUWORD(UBYTE type,UWORD blockpage,UWORD offset)
{
    UWORD ret = 0x0000;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getUWORD()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        memcpy(&ret, ptr, sizeof(UWORD));
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        memcpy(&ret, ptr, sizeof(UWORD));
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return ret;
    }

    if(_bef) ret = bswap_16(ret);

    return ret;
}

DWORD hal::getDWORD(UBYTE type,UWORD blockpage,UWORD offset)
{
    DWORD ret = 0x00000000;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getDWORD()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        memcpy(&ret, ptr, sizeof(DWORD));
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        memcpy(&ret, ptr, sizeof(DWORD));
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return ret;
    }

    if(_bef) ret = bswap_32(ret);

    return ret;
}

UDWORD hal::getUDWORD(UBYTE type,UWORD blockpage,UWORD offset)
{
    UDWORD ret = 0x00000000;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getUDWORD()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        memcpy(&ret, ptr, sizeof(UDWORD));
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        memcpy(&ret, ptr, sizeof(UDWORD));
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return ret;
    }

    if(_bef) ret = bswap_32(ret);

    return ret;
}

QWORD hal::getQWORD(UBYTE type,UWORD blockpage,UWORD offset)
{
    QWORD ret = 0x0000000000000000;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getQWORD()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        memcpy(&ret, ptr, sizeof(QWORD));
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        memcpy(&ret, ptr, sizeof(QWORD));
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return ret;
    }

    if(_bef) ret = bswap_64(ret);

    return ret;
}

UQWORD hal::getUQWORD(UBYTE type,UWORD blockpage,UWORD offset)
{
    UQWORD ret = 0x0000000000000000;
    UBYTE *ptr;

    if(!_si.open) return ret;
    _lasterrorfunc = "getUQWORD()";
    if(offset >= _hi.blocksize) {_lasterror = HALERR_PARA3; return 0;}

    if(type == GT_DATA)
    {
        if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize) + offset;
        memcpy(&ret, ptr, sizeof(UQWORD));
    }
    else if(type == GT_PAGE)
    {
        if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return ret;}
        ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7)) + offset;
        memcpy(&ret, ptr, sizeof(UQWORD));
    }
    else
    {
        _lasterror = HALERR_PARA1;
        return ret;
    }

    if(_bef) ret = bswap_64(ret);

    return ret;
}

// Schreibt nbytes von Block oder Page blockpage in Datei hfile
// type:
// WRF_DATA = Block (Puffer data)
// WRF_PAGE = Page (Puffer pages)
// Bei Rückgabe false, Fehler über getLastError() und getLastErrorFunc() abrufen
bool hal::writeToFile(UBYTE type,UWORD blockpage,UWORD nbytes,int hfile)
{
    UBYTE *ptr;

    _lasterrorfunc = "writeToFile()";
    if(!_si.open) {_lasterror = HALERR_SRCCLOSED; return false;}
    if(hfile == -1) {_lasterror = HALERR_PARA4; return false;}
    if(nbytes > _hi.blocksize) {_lasterror = HALERR_PARA3; return false;}

    _lasterror = ERR_OK;

    switch(type)
    {
        case WRF_DATA:
        {
            if(blockpage >= _hi.datablocks) {_lasterror = HALERR_PARA2; return false;}
            ptr = static_cast<UBYTE *>(_data) + (blockpage * _hi.blocksize);
            if(write(hfile,ptr,nbytes) != static_cast<ssize_t>(nbytes))
            {
                _lasterror = HALERR_WRITEFILE;
                return false;
            }
            break;
        }

        case WRF_PAGE:
        {
            if(blockpage >= _hi.pages) {_lasterror = HALERR_PARA2; return false;}
            ptr = static_cast<UBYTE *>(_pages) + (blockpage * (_hi.blocksize + 7));
            if(write(hfile,ptr,nbytes) != static_cast<ssize_t>(nbytes))
            {
                _lasterror = HALERR_WRITEFILE;
                return false;
            }
            break;
        }

        default:
        {
            _lasterror = HALERR_PARA1;
            return false;
        }
    }

    return true;
}
////////////////////////////////////////////////////////////////////////////////////////////////////////////////



hal::~hal()
{
    if(_si.volumeopen) closeVolume();
    if(_si.partitionopen) closePartition();
    closeSource();

    if(_data != MAP_FAILED) munmap(_data,((_hi.blocksize*_hi.datablocks)+7));
    if(_pages != MAP_FAILED) munmap(_pages,((_hi.blocksize+7)*_hi.pages));
}
