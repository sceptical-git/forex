/***************************************************************************************************************
 *
 *  Datei: file_system.cpp                                                                        Version:0.9.3b
 *
 *  Kapselt die HAL und Dateisystemtreiber ein
 *
 ***************************************************************************************************************/

#ifndef FILE_SYSTEM_CPP
#define FILE_SYSTEM_CPP

#include "include/file_system.h"

file_system::file_system(void)
{
    _lasterror = ERR_OK;
    _fat = NULL;
}

// Allgemeine Infos über die HAL
// (siehe struct hal_info)
void file_system::getHalInfo(hal_info &hi)
{
    _h.getHalInfo(hi);
}

// Allgemeine Infos über die geöffnete Datenquelle
// (siehe struct source_info)
// Bei Rückgabe false getLastError() aufrufen
bool file_system::getSourceInfo(source_info &si)
{
    return _h.getSourceInfo(si);
}

// Öffnet das physikalische Disk-Image filename an Offset offset
// Bei Rückgabe false getLastError() aufrufen
bool file_system::openImage(std::string filename,UWORD offset)
{
    return _h.openImage(filename,offset);
}

// Setzt Liste der block devices auf Anfang
// Bei Rückgabe false getLastError() aufrufen
bool file_system::beginDeviceList(void)
{
    return _h.beginDeviceList();
}

// Übergibt aktuelles Device aus der Liste und inkrementiert Listenindex
// Bei Rückgabe false ist gibt es keinen weiteren Eintrag mehr
bool file_system::getNextDevice(device_info &di)
{
    return _h.getNextDevice(di);
}

// Öffnet block device über die device ID
// aus dem struct device_info
// Bei Rückgabe false getLastError() aufrufen
bool file_system::openDevice(UBYTE deviceid)
{
    return _h.openDevice(deviceid);
}

// Informationen über Partition partition (0-4)
// (siehe struct partition_info)
// Bei Rückgabe false getLastError() aufrufen
bool file_system::getPartitionInfo(UBYTE partition,partition_info &pi)
{
    return _h.getPartitionInfo(partition,pi);
}

// Öffnet Partition partition
// Bei Rückgabe false getLastError() aufrufen
bool file_system::openPartition(UBYTE partition)
{
    return _h.openPartition(partition);
}

// Schließt aktuell geöffnete Partition
// Bei Rückgabe false getLastError() aufrufen
bool file_system::closePartition(void)
{
    return _h.closePartition();
}

// Schließt aktuell geöffnete Datenquelle
void file_system::closeSource(void)
{
    return _h.closeSource();
}

// Initalisiert den Dateisystem-Treiber
// Hierfür muss die HAL eine Partition oder ein Volume geöffnet haben,
// in dem ein gültiger Boot-Sektor eines unterstüzten Dateisystems
// gefunden wurde
// Bei Rückgabe false getLastError() aufrufen
bool file_system::init(void)
{
    bool initok = false;

    _h.getHalInfo(_hi);
    _h.getSourceInfo(_si);

    if(!_si.open || ( (!_si.partitionopen) && (_si.volumeopen) )) {_lasterror = FATERR_HAL; return false;}

    switch(_si.fs)
    {
        case FS_FAT12:
        {
            _fat = new fat_driver;
            if(!_fat->init(&_h))
            {
                ;
            } else {
                initok = true;
            }
            break;
        }
        case FS_FAT16:
        {
            _fat = new fat_driver;
            if(!_fat->init(&_h))
            {
                ;
            } else {
                initok = true;
            }
            break;
        }
        case FS_FAT32:
        {
            _fat = new fat_driver;
            if(!_fat->init(&_h))
            {
                ;
            } else {
                initok = true;
            }
            break;
        }
    }

    if(initok)
    {
        return true;
    } else {
        return false;
    }
}

UBYTE file_system::getLastError(void)
{
    switch(_si.fs)
    {
        case FS_FAT12:
        {
            return _fat->getLastError();
        }
        case FS_FAT16:
        {
            return _fat->getLastError();
        }
        case FS_FAT32:
        {
            return _fat->getLastError();
        }
    }

    return ERR_OK;
}

void file_system::getFatInfo(fat_info &fi)
{
    switch(_si.fs)
    {
        case FS_FAT12:
        {
            _fat->getFatInfo(fi);
            break;
        }
        case FS_FAT16:
        {
            _fat->getFatInfo(fi);
            break;
        }
        case FS_FAT32:
        {
            _fat->getFatInfo(fi);
            break;
        }
    }
}

bool file_system::validName(std::string &name)
{
    switch(_si.fs)
    {
        case FS_FAT12:
        {
            return _fat->validName(name);
        }
        case FS_FAT16:
        {
            return _fat->validName(name);
        }
        case FS_FAT32:
        {
            return _fat->validName(name);
        }
    }

    return true;
}

void file_system::getChain(UDWORD cluster,chain_info &chi);
{
    switch(_si.fs)
    {
        case FS_FAT12:
        {
            _fat->getChain(chi);
            break;
        }
        case FS_FAT16:
        {
            _fat->getChain(chi);
            break;
        }
        case FS_FAT32:
        {
            _fat->getChain(chi);
            break;
        }
    }
}

file_system::~file_system/(void)
{
    if(_fat != NULL) delete _fat;
}

#endif
