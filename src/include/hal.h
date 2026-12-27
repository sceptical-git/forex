#ifndef HAL_H
#define HAL_H

#include        "forex.h"

#define         HAL_BLOCK_SIZE              512
#define         DATA_BLOCKS                 256
#define         PAGES                       8

#define         SRC_UNKNOWN                 0x00
#define         SRC_DEVICE                  0x01
#define         SRC_IMAGE                   0x02

#define         DEVICE_UNKNOWN              0x00
#define         DEVICE_PARTS                0x01
#define         DEVICE_VOLUME               0x02

#define         GT_DATA                     0x00
#define         GT_PAGE                     0x01

#define         WRF_DATA                    0x00
#define         WRF_PAGE                    0x01

#define         CP_DD                       0x00
#define         CP_DP                       0x01
#define         CP_PP                       0x03

#define         HALERR_MEMORY               0x0001
#define         HALERR_OPENDEVS             0x0002
#define         HALERR_NODEVS               0x0003

#define         HALERR_SRCOPEN              0x0004
#define         HALERR_SRCCLOSED            0x0005
#define         HALERR_NOPARTS              0x0006
#define         HALERR_PARA1                0x0007
#define         HALERR_PARA2                0x0008
#define         HALERR_PARA3                0x0009
#define         HALERR_PARA4                0x000A
#define         HALERR_READ                 0x000B
#define         HALERR_OPENFILE             0x000C
#define         HALERR_WRITEFILE            0x000D
#define         HALERR_PARTOPEN             0x000E
#define         HALERR_VOLUMEOPEN           0x000F
#define         HALERR_PARTCLOSED           0x0010
#define         HALERR_NOVOLUME             0x0011
#define         HALERR_VOLUMECLOSED         0x0012
#define         HALERR_FSUNKNOWN            0x0013
#define         HALERR_INVALIDPART          0x0014
#define         HALERR_OPENDEV              0x0015
#define         HALERR_PARTUNUSED           0x0016
#define         HALERR_INVALIDIMAGE         0x0017
#define         HALERR_INVALIDDEVICE        0x0018


struct hal_info
{
                UWORD                       blocksize;      // Blockgröße (512)
                UWORD                       datablocks;     // Anzahl Blöcke im Puffer
                UBYTE                       pages;          // Anzahl Pages
};

struct source_info
{
                int                         hndl;           // Datei-Handle
                bool                        noaccess;       // Kein Zugriff
                bool                        open;           // Datenquelle geöffnet
                bool                        partitionopen;  // Partition geöffnet
                UBYTE                       partition;      // Aktuell geöffnete Partition
                bool                        volumeopen;     // Volume geöffnet
                UBYTE                       type;           // Typ der Datenquelle
                UQWORD                      offset;         // Offset bei Images (64-Bit für große Container)
                UBYTE                       deviceid;
                UBYTE                       dtype;
                std::string                 name;
                bool                        blockali;       // Größe passt zur Blockgröße
                UBYTE                       fs;             // Dateisystemtyp
                UQWORD                      sizeb;          // Größe in Byte
                UQWORD                      sizekb;         // Größe in Kilobyte
                UQWORD                      sizemb;         // Größe in Megabyte
                UQWORD                      sizegb;         // Größe in Gigabyte
                UQWORD                      nblocks;        // Anzahl Blöcke
                UQWORD                      cur_startblock; // Startblock aktueller Bereich
                UQWORD                      cur_nblocks;    // Blöcke aktueller Bereich
};

struct device_info
{
                bool                        noaccess;       // Kein Zugriff
                UBYTE                       deviceid;       // ID
                UBYTE                       dtype;          // Typ
                std::string                 name;           // Name
                bool                        blockali;       // Größe passt zur Blockgröße
                UBYTE                       fs;             // Dateisystemtyp
                UQWORD                      sizeb;          // Größe in Byte
                UQWORD                      sizekb;         // Größe in Kilobyte
                UQWORD                      sizemb;         // Größe in Megabyte
                UQWORD                      sizegb;         // Größe in Gigabyte
                UQWORD                      nblocks;        // Blöcke
};

struct partition_info
{
                bool                        bootable;       // Bootfähig
                bool                        hidden;         // Versteckt
                bool                        open;           // Geöffnet
                UBYTE                       type;           // Typ ID
                std::string                 typestring;     // Typangabe als String
                UDWORD                      startblock;     // Erster Block
                UDWORD                      nblocks;        // Anzahl Blöcke
                bool                        bootsector;     // Bootsektor gefunden
                UWORD                       fs;             // Dateisystemtyp
};

class hal
{
    private:
                hal_info                    _hi;
                source_info                 _si;
                device_info                 _di;
                partition_info              _pi[4];
                std::vector<std::string>    _devices;
                UBYTE                       _deviceidx;
                UWORD                       _lasterror;
                std::string                 _lasterrorfunc;
                bool                        _pageused[PAGES];
                bool                        _bef;
                bool                        _readerror;
                void                        *_pages;
                void                        *_data;

                void                        _inithi(void);
                void                        _initsi(void);
                void                        _initdi(void);
                void                        _initpi(void);
                bool                        _initdevices(void);
                bool                        _bASCII(UBYTE c);
                UBYTE                       _identBoot(UBYTE page);
                void                        _identType(UBYTE type,std::string &string,bool &hidden);
                bool                        _checkPartition(UDWORD startblock,UDWORD nblocks);
                bool                        _parseSourceLayout(bool rejectUnknownImage);
                bool                        _readExact(int fd, UBYTE *buf, size_t expected, size_t zeroPad);
                UQWORD                      _abs(UQWORD block);
                UQWORD                      _off(UQWORD block);
    public:
                                            hal(void);

                UWORD                       getLastError(void);
                std::string                 getLastErrorFunc(void);
                void                        resetLastError(void);
                bool                        getBEF(void);
                void                        setBEF(bool bef);
                void                        getHalInfo(hal_info &hi);
                bool                        getSourceInfo(source_info &si);

                bool                        openImage(std::string filename,UQWORD offset);

                bool                        beginDeviceList(void);
                bool                        getNextDevice(device_info &di);
                bool                        openDevice(UBYTE deviceid);

                bool                        getPartitionInfo(UBYTE partition,partition_info &pi);
                bool                        openPartition(UBYTE partition);
                bool                        closePartition(void);
                bool                        openVolume(void);
                bool                        closeVolume(void);

                void                        closeSource(void);

                bool                        regPage(UBYTE &page);
                bool                        freePage(UBYTE page);

                bool                        readData(UQWORD block,UWORD nsectors);
                bool                        readDataSplit(UQWORD block1,UQWORD block2,UWORD nblocks);
                bool                        readPage(UQWORD block,UBYTE page);

                bool                        compare(UBYTE type,UWORD blockpage1,UWORD blockpage2);

                BYTE                        getBYTE(UBYTE type,UWORD blockpage,UWORD offset);
                UBYTE                       getUBYTE(UBYTE type,UWORD blockpage,UWORD offset);
                WORD                        getWORD(UBYTE type,UWORD blockpage,UWORD offset);
                UWORD                       getUWORD(UBYTE type,UWORD blockpage,UWORD offset);
                DWORD                       getDWORD(UBYTE type,UWORD blockpage,UWORD offset);
                UDWORD                      getUDWORD(UBYTE type,UWORD blockpage,UWORD offset);
                QWORD                       getQWORD(UBYTE type,UWORD blockpage,UWORD offset);
                UQWORD                      getUQWORD(UBYTE type,UWORD blockpage,UWORD offset);

                bool                        writeToFile(UBYTE type,UWORD blockpage,UWORD nbytes,int hfile);

                UQWORD                      relblock(UQWORD absoff);
                UQWORD                      reloff(UQWORD absoff);

                                            ~hal(void);
};

#endif
