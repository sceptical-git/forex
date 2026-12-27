#ifndef FILE_SYSTEM_H
#define FILE_SYSTEM_H

#include "fat_driver.h"
#include "hal.h"

class file_system
{
    private:
                UWORD                   _lasterror;     // Letzter Fehler
                hal                     _h;             // HAL-Objekt
                fat_driver             *_fat;           // Treiber für FAT12/16/32
                //exfat_driver           *_exfat;         // Treiber für exFAT
                //tfat_driver            *_tfat;          // Treiber für TFAT
                //exfat_driver           *_xfat;          // Treiber für XFAT
                //ntfs_driver            *_ntfs;          // Treiber für NTFS
                source_info             _si;            // Informationen über Datenquelle
                hal_info                _hi;            // Informationen über die HAL

    public:
                                        file_system(void);

                                        // HAL-Funktionen
                void                    getHalInfo(hal_info &hi);
                bool                    getSourceInfo(source_info &si);
                bool                    openImage(std::string filename,UWORD offset);
                bool                    beginDeviceList(void);
                bool                    getNextDevice(device_info &di);
                bool                    openDevice(UBYTE deviceid);
                bool                    getPartitionInfo(UBYTE partition,partition_info &pi);
                bool                    openPartition(UBYTE partition);
                bool                    closePartition(void);
                void                    closeSource(void);

                                        // Dateisystem-Funktionen
                bool                    init(void);
                UBYTE                   getLastError(void);
                void                    resetLastError(void);
                void                    getFatInfo(fat_info &fi);
                bool                    validName(std::string &name);
                void                    getChain(UDWORD cluster,chain_info &chi);

                bool                    freeCluster(UDWORD cluster);
                bool                    endCluster(UDWORD cluster);
                bool                    badCluster(UDWORD cluster);
                void                    readCluster(UDWORD cluster);

                bool                    getDirEntry(fatdirentry_info &fdi);
                bool                    openRoot(void);
                bool                    openDir(std::string &name);
                bool                    openPrev(void);
                void                    resetDir(void);
                void                    saveDir(void);
                void                    restoreDir(void);

                BYTE                    getBYTE(UWORD rsector,UWORD offset);
                UBYTE                   getUBYTE(UWORD rsector,UWORD offset);
                WORD                    getWORD(UWORD rsector,UWORD offset);
                UWORD                   getUWORD(UWORD rsector,UWORD offset);
                DWORD                   getDWORD(UWORD rsector,UWORD offset);
                UDWORD                  getUDWORD(UWORD rsector,UWORD offset);
                QWORD                   getQWORD(UWORD rsector,UWORD offset);
                UQWORD                  getUQWORD(UWORD rsector,UWORD offset);

                void                    writeToFile(UWORD rsector,UWORD nbytes,int hfile);
};

#endif
