#ifndef FOREX_H
#define FOREX_H

// Bibliotheken
#include <algorithm>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <string>
#include <sstream>
#include <vector>
#include <cstring>
#include <cstdint>
#include <unistd.h>
#include <termios.h>
#include <fcntl.h>
#include <dirent.h>
#include <byteswap.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <linux/fs.h>

#define     APP_NAME            "forex"
#define     APP_VERSION         "0.9.3b"

#define     ERR_OK              0x00

#define     SEC_DATA            0x00
#define     SEC_FIRST           0x01
#define     SEC_FAT             0x02

#define     FS_UNKNOWN          0x00
#define     FS_FAT12            0x01
#define     FS_FAT16            0x02
#define     FS_FAT32            0x03
#define     FS_EXFAT            0x04
#define     FS_NTFS             0x05
#define		FS_EXT				0x06

#define     COLOR_RESET         "\033[0m"
#define     COLOR_RED           "\033[01;31m"
#define     COLOR_GREEN         "\033[01;32m"
#define     COLOR_YELLOW        "\033[01;33m"
#define     COLOR_BLUE          "\033[01;34m"

#define     KEY_ENTER           10
#define     KEY_ESC             27
#define     KEY_ARROW_UP        1000
#define     KEY_ARROW_DOWN      1001
#define     KEY_ARROW_RIGHT     1002
#define     KEY_ARROW_LEFT      1003

typedef     int8_t              BYTE;
typedef     uint8_t		        UBYTE;
typedef     int16_t             WORD;
typedef     uint16_t      		UWORD;
typedef     int32_t             DWORD;
typedef     uint32_t        	UDWORD;
typedef     int64_t             QWORD;
typedef     uint64_t	 		UQWORD;

typedef     unsigned short      ERR;

struct collection
{
    UQWORD                      files;
    UQWORD                      filessize;
    UQWORD                      efiles;
    UQWORD                      efilessize;
    UQWORD                      dirs;
    UQWORD                      dirssize;
    UQWORD                      edirs;
    UQWORD                      edirssize;
};

bool executeCommand(std::vector<std::string> &command);
void usage(void);
bool initPara(char *para);
bool openImage(void);
bool openDevice(void);
bool openPartition(void);
void cleanup(void);

#endif
