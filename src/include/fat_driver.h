#ifndef FAT_DRIVER_H
#define FAT_DRIVER_H

#include        "forex.h"
#include        "hal.h"

#define         FATERR_HAL                          0x0001
#define         FATERR_BOOT                         0x0002
#define         FATERR_FAT                          0x0003
#define         FATERR_ROOT                         0x0004
#define         FATERR_INVDIR                       0x0005

#define         FATENT_BAD                          0x0FFFFFF7      // FAT-Eintrag bad cluster
#define         FATENT_END                          0x0FFFFFFF      // FAT-Eintrag end of chain

struct fat_info
{
    UBYTE                                           fs;             // FAT-Version
    UWORD                                           secsize;        // Sektorgröße
    UBYTE                                           secsperclu;     // Sektoren pro Kluster
    UWORD                                           nrsecs;         // Reservierte Sektoren
    UBYTE                                           nfats;          // Anzahl FATs
    UWORD                                           nrootents;      // Anzahl Einträge im Stammordner FAT12/16
    UWORD                                           nsecs;          // Anzahl Sektoren FAT12/16
    UWORD                                           nsecsperfat;    // Anzahl Sektoren pro FAT FAT12/16
    UDWORD                                          rootclu32;      // Kluster Stammordner FAT32
    UDWORD                                          nsecs32;        // Anzahl Sektoren FAT32
    UDWORD                                          nsecsperfat32;  // Anzahl Sektoren pro FAT FAT32
    UDWORD                                          nclusters;      // Anzahl Kluster
    UDWORD                                          clastalloc;     // Letzter allokierter Kluster
    UDWORD                                          nfreeclusters;  // Anzahl freie Kluster
    bool                                            formatted;      // Formatiert?
    bool                                            fat_mismatch;   // Forensik-Flag: Abweichung zwischen FAT1 und FAT2
};

struct chain_info
{
    bool                                            state;          // Status Klusterkette
    std::vector<UDWORD>                             chain;          // Klusterkette
};

struct date_info
{
    UBYTE                                           day;
    UBYTE                                           month;
    UWORD                                           year;
};

struct time_info
{
    UBYTE                                           hour;
    UBYTE                                           minute;
    UBYTE                                           second;
};

struct fatdirentry_info
{
    bool                                            badclu;         // Bad Cluster Flag
    bool                                            valid;          // Gültiger Eintrag
    bool                                            lfn;            // LFN-Eintrag (VFAT)
    UBYTE                                           ucpage;         // Unicode Page (bei LFN-Eintrag)
    bool                                            dir;            // Ordner
    bool                                            readonly;       // Nur lesen
    bool                                            hidden;         // Versteckt
    bool                                            system;         // System
    bool                                            volume;         // Volume-Eintrag
    bool                                            arch;           // Archiv
    bool                                            device;         // Device
    bool                                            deleted;        // Gelöscht-Eintrag
    std::string                                     name;           // Standard-Eintrag: Kurzname
                                                                    // LFN-Eintrag: Langname dieses einzelnen Eintrags
    std::string                                     lfname;         // Standard-Eintrag: Gesamter Langname
                                                                    // LFN-Eintrag: Nicht benutzt
    date_info                                       crtdate;        // Anlagedatum
    time_info                                       crttime;        // Anlagezeit
    date_info                                       moddate;        // Datum letzte Änderung
    time_info                                       modtime;        // Zeit letzte Änderung
    date_info                                       accdate;        // Datum letzter Zugriff
    UDWORD                                          size;           // Größe
    UDWORD                                          cluster;        // Startkluster
    bool                                            freeclu;        // Status Startkluster (true = frei, false = allokiert)
    UWORD                                           nols;           // Anzahl Sektoren im Drive-Slack
};

class fat_driver
{
    private:
                UWORD                               _lasterror;
                UBYTE                               _pbs;
                UBYTE                               _p1fat;
                UBYTE                               _p2fat;
                UDWORD                              _sfat1;
                UDWORD                              _sfat2;
                UDWORD                              _sdata;
                UDWORD                              _sroot;
                UDWORD                              _srcurfat;
                UDWORD                              _ccurbase;
                UDWORD                              _ccur;

                bool                                _rootpage;
                UDWORD                              _nrootpages;
                UDWORD                              _currootpage;

                bool                                _datainit;
                UDWORD                              _clusperdata;
                UWORD                               _offsec;

                bool                                _root;
                UDWORD                              _ccurdir;
                UDWORD                              _ccurdirch;
                UDWORD                              _curidx;
                UDWORD                              _cprevdir;

                bool                                _roottmp;
                UDWORD                              _ccurdirtmp;
                UDWORD                              _ccurdirchtmp;
                UDWORD                              _curidxtmp;
                UDWORD                              _cprevdirtmp;

                // Virtuelle Ordner
                std::vector<std::vector<UDWORD>>    _vdirs;             // Virtuelle Ordner
                std::vector<bool>                   _vdcomplete;        // Vollständigkeitsstatus der virtuellen Ordner
                bool                                _vdiropen;          // Virtueller Ordner geöffnet?
                bool                                _vdirlist;          // Verweist Eintrags-Index im Stammordner gerade auf
                                                                        // einen virtuellen Ordner?
                UWORD                               _vdiridx;           // Aktueller Index im vdirs-Vektor

                std::string                         _lfname;

                hal_info                            _hi;
                fat_info                            _fi;
                hal                                 *_h;

                bool                                _validChar(BYTE c);
                void                                _fillVDirEntry(fatdirentry_info &fdi, UWORD idx);
    public:
                                                    fat_driver(void);
                UDWORD                              clutosec(UDWORD cluster);
                UBYTE                               getLastError(void);
                void                                getFatInfo(fat_info &fi);
                bool                                init(hal *h);
                UDWORD                              getFATEntry(UDWORD cluster);
                bool                                validName(std::string &name);
                void                                getChain(UDWORD cluster,chain_info &chi);
                bool                                freeCluster(UDWORD cluster);
                bool                                endCluster(UDWORD cluster);
                bool                                badCluster(UDWORD cluster);
                void                                readCluster(UDWORD cluster);
                bool                                dirCluster(void);

                bool                                addVDir(void);
                bool                                addVDirCluster(UWORD vdirid);

                bool                                getDirEntry(fatdirentry_info &fdi);
                bool                                openRoot(void);
                bool                                openDir(std::string &name);
                bool                                openPrev(void);
                void                                saveDir(void);
                void                                restoreDir(void);
                void                                resetDir(void);
                BYTE                                getBYTE(UWORD rsector,UWORD offset);
                UBYTE                               getUBYTE(UWORD rsector,UWORD offset);
                WORD                                getWORD(UWORD rsector,UWORD offset);
                UWORD                               getUWORD(UWORD rsector,UWORD offset);
                DWORD                               getDWORD(UWORD rsector,UWORD offset);
                UDWORD                              getUDWORD(UWORD rsector,UWORD offset);
                QWORD                               getQWORD(UWORD rsector,UWORD offset);
                UQWORD                              getUQWORD(UWORD rsector,UWORD offset);
                void                                writeToFile(UWORD rsector,UWORD nbytes,int hfile);
};

#endif
