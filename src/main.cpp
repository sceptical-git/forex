/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: main.cpp
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizenz, siehe license.txt
 *
 ***************************************************************************************************************/

#include "include/forex.h"
#include "include/hal.h"
#include "include/filter.h"
#include "include/find.h"
#include "include/fat_driver.h"
#include "include/user_interface.h"
#include "include/linux_interface.h"
#include "include/commands.h"

// Objects
hal                         h;
fat_driver                 *fat = nullptr;
filter                      fltr;
find                        fnd;
user_interface              ui;
linux_interface             lin;

// Structs
fat_info                    fi;
hal_info                    hi;
source_info                 si;
collection                  coll;

std::vector<std::string> 	recurdirs;
bool 						recur = false;
UBYTE                       sourceid = 0x00;
std::string                 filename;
UQWORD                      offset = 0;
bool                        scan = false;
UBYTE                       format = 0x01;
UQWORD                      clastunf = 0;
std::string                 fnoutput = "output.txt";
bool                        fout = false;

static bool initFatDriver(const std::string &fsLabel, bool isFat32)
{
    std::cout << "Init file system " << fsLabel << " . . . ";
    fat = new fat_driver;
    if(!fat->init(&h))
    {
        std::cout << COLOR_RED;
        std::cout << "Error" << std::endl;
        std::cout << COLOR_RESET;

        UBYTE err = fat->getLastError();
        switch(err)
        {
            case FATERR_HAL:
            {
                std::cout << "-> HAL not ready" << std::endl << std::endl;
                break;
            }
            case FATERR_BOOT:
            {
                std::cout << "-> Invalid boot sector" << std::endl << std::endl;
                break;
            }
            case FATERR_FAT:
            {
                std::cout << "-> FAT1 != FAT2" << std::endl << std::endl;
                break;
            }
            case FATERR_ROOT:
            {
                std::cout << "-> Opening root directory" << std::endl << std::endl;
                break;
            }
            default:
            {
                std::cout << "-> Unknown FAT error (0x" << std::hex << (int)err << std::dec << ")" << std::endl << std::endl;
                break;
            }
        }
        return false;
    }

    std::cout << COLOR_GREEN;
    std::cout << "OK" << std::endl;
    std::cout << COLOR_RESET;

    fat->getFatInfo(fi);

    if(fi.fat_mismatch)
    {
        std::cout << COLOR_YELLOW;
        std::cout << "WARNING: FAT1 and FAT2 do not match!" << std::endl;
        std::cout << COLOR_RESET;
    }

    std::cout << COLOR_BLUE << "Sectors per cluster   " << COLOR_RESET << (int)fi.secsperclu << std::endl;
    std::cout << COLOR_BLUE << "Reserved sectors      " << COLOR_RESET << fi.nrsecs << std::endl;
    if(isFat32)
    {
        std::cout << COLOR_BLUE << "Sectors per FAT       " << COLOR_RESET << fi.nsecsperfat32 << std::endl;
        std::cout << COLOR_BLUE << "FATs                  " << COLOR_RESET << (int)fi.nfats << std::endl;
        std::cout << COLOR_BLUE << "Sectors               " << COLOR_RESET << fi.nsecs32 << std::endl;
    }
    else
    {
        std::cout << COLOR_BLUE << "Sectors per FAT       " << COLOR_RESET << fi.nsecsperfat << std::endl;
        std::cout << COLOR_BLUE << "FATs                  " << COLOR_RESET << (int)fi.nfats << std::endl;
        std::cout << COLOR_BLUE << "Max. root entries     " << COLOR_RESET << fi.nrootents << std::endl;
        std::cout << COLOR_BLUE << "Sectors               " << COLOR_RESET << (fi.nsecs ? fi.nsecs : fi.nsecs32) << std::endl;
    }

    std::cout << COLOR_BLUE << "Clusters              " << COLOR_RESET << fi.nclusters << std::endl;
    UQWORD freePct = (fi.nclusters > 0) ? ((static_cast<UQWORD>(fi.nfreeclusters) * 100) / fi.nclusters) : 0;
    std::cout << COLOR_BLUE << "Free clusters         " << COLOR_RESET << fi.nfreeclusters << " (" << freePct << "%)" << std::endl;

    if(fi.clastalloc) std::cout << COLOR_BLUE << "Last alloc. cluster   " << COLOR_RESET << fi.clastalloc << std::endl;
    if(isFat32) std::cout << COLOR_BLUE << "Cluster root          " << COLOR_RESET << fi.rootclu32 << std::endl;

    if(fi.formatted)
    {
        std::cout << COLOR_BLUE << "Formatted             " << COLOR_RESET << "Yes" << std::endl << std::endl;
    }
    else
    {
        std::cout << COLOR_BLUE << "Formatted             " << COLOR_RESET << "No" << std::endl << std::endl;
    }

    ui.pushDir(fsLabel);
    fltr.init(2, fi.nclusters + 1);
    return true;
}

int main(int argc,char **argv)
{
    int i;
    bool prompt;
    bool exit;
    UWORD err;
    std::vector<std::string> command;
    std::string commandtemp;
    bool commandinput = true;

    if(argc < 2)
    {
        usage();
        return 1;
    }

    for(i = 1; i < argc; i++)
    {
        if(initPara(argv[i])) return 1;
    }

    if(sourceid == 0x00)
    {
		std::cout << COLOR_RED;
        std::cout << "Error: Specify -d or -i" << std::endl << std::endl;
		std::cout << COLOR_RESET;
        usage();
        return 1;
    }

    if( (sourceid == 0x02) && filename.empty() )
    {
		std::cout << COLOR_RED;
        std::cout << "Error: Specify file name for -i" << std::endl << std::endl;
		std::cout << COLOR_RESET;
        return 1;
    }

    err = lin.init();

    if(err != ERR_OK)
    {
        std::cout << COLOR_YELLOW;
        std::cout << "WARNING: ";

        switch(err)
        {
            case LINERR_PATHMAIN:
            {
                std::cout << "/usr/local/share/forex does not exist" << std::endl;
                break;
            }
            case LINERR_PATHEXT:
            {
                std::cout << "/usr/local/share/forex/extract does not exist" << std::endl;
                break;
            }
            case LINERR_PATHREC:
            {
                std::cout << "/usr/local/share/forex/recover does not exist" << std::endl;
                break;
            }
        }

        std::cout << "Set a base path to extract and recover data!" << std::endl << std::endl;
        std::cout << COLOR_RESET;
    }

    err = h.getLastError();

    if(err != ERR_OK)
    {
        std::cout << COLOR_RED;
        std::cout << "ERROR: ";

        switch(err)
        {
            case HALERR_MEMORY:
            {
                std::cout << "Out of memory" << std::endl << std::endl;
                break;
            }
            case HALERR_OPENDEVS:
            {
                std::cout << "Open block devices failed" << std::endl << std::endl;
                break;
            }
            case HALERR_NODEVS:
            {
                std::cout << "No block devices found" << std::endl << std::endl;
                break;
            }
        }

        std::cout << COLOR_RESET;
        return 1;
    }

    h.getHalInfo(hi);

    switch(sourceid)
    {
        case 0x01:
        {
            if(!openDevice())
            {
                h.closeSource();
                cleanup();
                return 1;
            }
            if(!h.getSourceInfo(si))
            {
                std::cout << COLOR_RED << "Failed to get device info" << COLOR_RESET << std::endl << std::endl;
                cleanup();
                return 1;
            }
            break;
        }
        case 0x02:
        {
            if(!openImage())
            {
                h.closeSource();
                cleanup();
                return 1;
            }
            if(!h.getSourceInfo(si))
            {
                std::cout << COLOR_RED << "Failed to get image info" << COLOR_RESET << std::endl << std::endl;
                cleanup();
                return 1;
            }
            break;
        }
        default:
        {
            break;
        }
    }

    std::cout << std::endl;

    switch(si.dtype)
    {
        case DEVICE_PARTS:
        {
            if(!openPartition())
            {
                h.closeSource();
                cleanup();
                return 1;
            }
            break;
        }
        case DEVICE_VOLUME:
        {
            if(!h.openVolume())
            {
                std::cout << COLOR_RED;
                std::cout << "Error opening volume" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                h.closeSource();
                cleanup();
                return 1;
            }
            break;
        }
        default:
        {
            std::cout << COLOR_RED;
            std::cout << "Unsupported device or image layout" << std::endl << std::endl;
            std::cout << COLOR_RESET;
            h.closeSource();
            cleanup();
            return 1;
        }
    }

    h.getSourceInfo(si);

    if(si.partitionopen)
    {
        switch(si.partition)
        {
            case 0x00: ui.pushDir("PART1"); break;
            case 0x01: ui.pushDir("PART2"); break;
            case 0x02: ui.pushDir("PART3"); break;
            case 0x03: ui.pushDir("PART4"); break;
        }
    }

    prompt = false;
    switch(si.fs)
    {
        case FS_FAT12:
        {
            prompt = initFatDriver("FAT12", false);
            break;
        }
        case FS_FAT16:
        {
            prompt = initFatDriver("FAT16", false);
            break;
        }
        case FS_FAT32:
        {
            prompt = initFatDriver("FAT32", true);
            break;
        }
        default:
        {
            std::cout << COLOR_RED;
            std::cout << "Unsupported file system" << std::endl << std::endl;
            std::cout << COLOR_RESET;
            break;
        }
    }

    h.resetLastError();

    ui.saveinitPrompt();

    exit = false;
    if(prompt)
    {
        while(!exit)
        {
            if(commandinput)
            {
                command.clear();
                ui.inputCommand(command);
                if(command.empty() || command[0].empty()) continue;
                commandtemp = command[0];
                exit = executeCommand(command);
                if(commandtemp != command[0]) commandinput = false;
            } else {
                commandtemp = command[0];
                exit = executeCommand(command);
                if(commandtemp == command[0]) commandinput = true;
            }

            err = h.getLastError();
            if(err != ERR_OK)
            {
                std::cout << COLOR_RED;
                std::cout << "HAL-Error: 0x" << std::hex << err << std::dec << std::endl;
                std::cout << "-> " << h.getLastErrorFunc() << std::endl << std::endl;
                std::cout << COLOR_RESET;
                exit = true;
            }
        }
    }

    h.closeSource();
    cleanup();

    return 0;
}

bool executeCommand(std::vector<std::string> &command)
{
    if(command.empty()) return false;

    if(command[0].size() > 6) // Rekursion
    {
        if( (command[0][0] == 'r') && (command[0][1] == 'e') &&
            (command[0][2] == 'c') && (command[0][3] == 'u') &&
            (command[0][4] == 'r') && recur ) {commandRecur(command); return false;}
    }

    if(command[0].size() == 2) // cd
    {
        if(command[0] == "cd") {commandCd(command); return false;}
    }

    if(command[0].size() == 3) // dir map
    {
        if(command[0] == "dir") {commandDir(command); return false;}
        if(command[0] == "map") {commandMap(command); return false;}
    }

    if(command[0].size() == 4)  // exit help info scan snap fout echo find cext crec
    {
        if( command[0] == "info" ) {commandInfo(); return false;}
        if( command[0] == "exit" ) {std::cout << std::endl; return true;}
        if( command[0] == "help" ) {commandHelp(command); return false;}
        if( command[0] == "scan" ) {commandScan(command); return false;}
        if( command[0] == "snap" ) {commandSnap(command); return false;}
        if( command[0] == "fout" ) {commandFout(command); return false;}
        if( command[0] == "echo" ) {commandEcho(command); return false;}
        if( command[0] == "find" ) {commandFind(command); return false;}
        if( command[0] == "fext" ) {commandExtract(command); return false;}
        if( command[0] == "frec" ) {commandRecover(command); return false;}
        if( command[0] == "path" ) {commandPath(command); return false;}
    }

    if(command[0].size() == 5)  // chain slack paths
    {
        if( command[0] == "chain" ) {commandChain(command); return false;}
        if( command[0] == "slack" ) {commandSlack(command); return false;}
        if( command[0] == "clear" ) {ui.clear(); return false;}
    }

    if(command[0].size() == 6)  // erased report filter
    {
        if( command[0] == "report" ) {commandReport(); return false;}
        if( command[0] == "filter" ) {commandFilter(command); return false;}
    }

    if(command[0].size() == 7)  // cluster extract recover
    {
        if( command[0] == "cluster" ) {commandCluster(command); return false;}
    }

    std::cout << COLOR_RED << "Unknown command (try help)" << COLOR_RESET << std::endl << std::endl;

    return false;
}

void usage(void)
{
    std::cout << "Usage: sudo forex -d|--disk" << std::endl;
    std::cout << "       forex -i|--image [-o:OFFSET] IMAGEFILE" << std::endl;
	std::cout << "       forex -v|--version" << std::endl;
	std::cout << "       forex -h|--help" << std::endl << std::endl;
    std::cout << "-d|--disk             Open a block device" << std::endl;
    std::cout << "-i|--image            Open an image file" << std::endl;
    std::cout << "       [-o:OFFSET]    Offset of image in IMAGEFILE" << std::endl;
    std::cout << "                      (default: 0)" << std::endl;
    std::cout << "       IMAGEFILE      Name of image file" << std::endl;
    std::cout << "-v|--version          Print program version" << std::endl;
    std::cout << "-h|--help             Print this page" << std::endl << std::endl;
}

bool initPara(char *para)
{
    std::string arg(para);

    if(arg.empty()) return false;

    if(arg[0] == '-')
    {
		if( (arg == "-v") || (arg =="--version") )
        {
    		std::cout << APP_NAME << " " << APP_VERSION;
        	std::cout << std::endl << std::endl;
			return true;
        }
        else if( (arg == "-h") || (arg =="--help") )
        {
        	usage();
            return true;
        }
        else if( (arg == "-d") || (arg =="--disk") )
        {
            if((sourceid == 0x02) || !filename.empty())
            {
                std::cout << "Error: Use -d OR -i" << std::endl << std::endl;
                return true;
            }
            if(offset != 0)
            {
                std::cout << "Error: Offset for -d not available" << std::endl << std::endl;
                return true;
            }
            sourceid = 0x01;
        }
        else if(arg == "-i" || (arg == "--image") )
        {
            if(sourceid == 0x01)
            {
                std::cout << "Error: Use -d OR -i" << std::endl << std::endl;
                return true;
            }
            sourceid = 0x02;
        }
        else if((arg.size() >= 3) && (arg[1] == 'o') && (arg[2] == ':'))
        {
            if(sourceid == 0x01)
            {
                std::cout << "Error: Offset for -d not available" << std::endl << std::endl;
                return true;
            }
            std::string off = arg.substr(3);
            if(off.empty())
            {
                std::cout << "Error: Missing value for -o:" << std::endl << std::endl;
                return true;
            }
            for(char ch : off)
            {
                if((ch < '0') || (ch > '9'))
                {
                    std::cout << "Error: Invalid offset value" << std::endl << std::endl;
                    return true;
                }
            }
            try
            {
                offset = std::stoull(off);
            }
            catch(...)
            {
                std::cout << "Error: Offset out of range" << std::endl << std::endl;
                return true;
            }
        }
        else
        {
            std::cout << "Error: Unknown parameter " << arg << std::endl << std::endl;
            return true;
        }
    }
    else
    {
        if(sourceid == 0x01)
        {
            std::cout << "Error: Image file not allowed with -d" << std::endl << std::endl;
            return true;
        }
        filename = arg;
    }

    return false;
}

bool openImage(void)
{
    UWORD err;
    source_info si_local;
    size_info sii;

    std::cout << "Opening file " << filename << " . . . ";
    if(!h.openImage(filename, offset))
    {
        std::cout << COLOR_RED << "Error" << COLOR_RESET << std::endl;

        err = h.getLastError();

        switch(err)
        {
            case HALERR_OPENFILE:
            {
                std::cout << "-> Could not open file" << std::endl << std::endl;
                break;
            }
            case HALERR_PARA2:
            {
                std::cout << "-> Offset exceeds file size" << std::endl << std::endl;
                break;
            }
            case HALERR_READ:
            {
                std::cout << "-> While reading file" << std::endl << std::endl;
                break;
            }
            case HALERR_INVALIDPART:
            {
                std::cout << "-> Invalid partition entry" << std::endl << std::endl;
                break;
            }
            case HALERR_INVALIDIMAGE:
            {
                std::cout << "-> Invalid image file" << std::endl << std::endl;
                break;
            }
            default:
            {
                std::cout << "-> HAL error 0x" << std::hex << err << std::dec << std::endl << std::endl;
                break;
            }
        }

        return false;
    }

    std::cout << COLOR_GREEN << "OK" << COLOR_RESET << std::endl;

    h.getSourceInfo(si_local);

    std::cout << COLOR_BLUE << "Type          " << COLOR_RESET;

    if(si_local.dtype == DEVICE_PARTS)
    {
        std::cout << "Partitioned (MBR)" << std::endl;
    }
    else
    {
        std::cout << "Volume" << std::endl;
        std::cout << COLOR_BLUE << "File system   " << COLOR_RESET;
        switch(si_local.fs)
        {
            case FS_UNKNOWN: std::cout << "Unknown" << std::endl; break;
            case FS_FAT12:   std::cout << "FAT12" << std::endl; break;
            case FS_FAT16:   std::cout << "FAT16" << std::endl; break;
            case FS_FAT32:   std::cout << "FAT32" << std::endl; break;
            case FS_EXFAT:   std::cout << "EXFAT" << std::endl; break;
            case FS_NTFS:    std::cout << "NTFS" << std::endl; break;
            case FS_EXT:     std::cout << "EXT" << std::endl; break;
            default:         std::cout << "Unknown" << std::endl; break;
        }
    }
    std::cout << COLOR_BLUE << "Offset        " << COLOR_RESET << si_local.offset << std::endl;
    std::cout << COLOR_BLUE << "Blocks        " << COLOR_RESET << si_local.nblocks << std::endl;
    std::cout << COLOR_BLUE << "Size          " << COLOR_RESET;

    ui.getSize(si_local.sizeb, sii);

    switch(sii.type)
    {
        case SIZE_BYTE:
        {
            std::cout << std::fixed << std::setprecision(1) << sii.size << " B" << std::endl;
            break;
        }
        case SIZE_KBYTE:
        {
            std::cout << std::fixed << std::setprecision(1) << sii.size << " KB" << std::endl;
            break;
        }
        case SIZE_MBYTE:
        {
            std::cout << std::fixed << std::setprecision(1) << sii.size << " MB" << std::endl;
            break;
        }
        case SIZE_GBYTE:
        {
            std::cout << std::fixed << std::setprecision(1) << sii.size << " GB" << std::endl;
            break;
        }
    }

    std::cout << std::endl;

    return true;
}

bool openDevice(void)
{
    bool isdev;
    bool selok;
    device_info di;
    UBYTE sel;
    UWORD itr;
    size_info sii;
    std::vector<UBYTE> devs;
    std::string devname;

    if(!h.beginDeviceList())
    {
        std::cout << COLOR_RED << "No block devices found" << COLOR_RESET << std::endl << std::endl;
        return false;
    }

    isdev = false;

    std::cout << "#  Name         Type           Blocks               Size" << std::endl;
    std::cout << "---------------------------------------------------------------------------" << std::endl;

    while(h.getNextDevice(di))
    {
        if( !di.noaccess &&
            ((di.dtype == DEVICE_PARTS) || ((di.dtype == DEVICE_VOLUME) && ((di.fs == FS_FAT12) || (di.fs == FS_FAT16) || (di.fs == FS_FAT32)))) )
        {
            std::cout << COLOR_GREEN;
            std::cout << std::left << std::setw(3) << (unsigned int)(di.deviceid + 1);
            isdev = true;
            devs.push_back(di.deviceid);
        } else {
            std::cout << COLOR_RED;
            std::cout << std::left << std::setw(3) << "-  ";
            h.resetLastError();
        }

        devname = di.name;
        ui.cutString(devname,12);
        std::cout << std::left << std::setw(12) << std::setfill(' ') << devname << " ";

        if(di.noaccess)
        {
            std::cout << COLOR_RED;
            std::cout << "No access" << std::endl;
            continue;
        }
        switch(di.dtype)
        {
            case DEVICE_UNKNOWN:
            {
                std::cout << std::left << std::setw(15) << std::setfill(' ') << "Unknown ";
                break;
            }
            case DEVICE_PARTS:
            {
                std::cout << std::left << std::setw(15) << std::setfill(' ') << "MBR ";
                break;
            }
            case DEVICE_VOLUME:
            {
                switch(di.fs)
                {
                    case FS_UNKNOWN: std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (Unknown) "; break;
                    case FS_FAT12:   std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (FAT12) "; break;
                    case FS_FAT16:   std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (FAT16) "; break;
                    case FS_FAT32:   std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (FAT32) "; break;
                    case FS_EXFAT:   std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (EXFAT) "; break;
                    case FS_NTFS:    std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (NTFS) "; break;
                    case FS_EXT:     std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (EXT) "; break;
                    default:         std::cout << std::left << std::setw(15) << std::setfill(' ') << "Volume (Unknown) "; break;
                }
                break;
            }
        }
        std::cout << std::left << std::setw(20) << std::setfill(' ') << (UQWORD)di.nblocks;

        ui.getSize(di.sizeb, sii);

        switch(sii.type)
        {
            case SIZE_BYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " B" << std::endl;
                break;
            }
            case SIZE_KBYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " KB" << std::endl;
                break;
            }
            case SIZE_MBYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " MB" << std::endl;
                break;
            }
            case SIZE_GBYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " GB" << std::endl;
                break;
            }
        }
    }

    std::cout << COLOR_RESET << std::endl;

    if(!isdev)
    {
        std::cout << COLOR_RED;
        std::cout << "No supported block devices" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return false;
    }

    std::cout << "Select block device " << COLOR_BLUE << "[0]" << COLOR_RESET << "Exit : ";

    while(1)
    {
        sel = ui.inputSelection();
        if(sel == 0)
        {
            sel = 255;
            break;
        } else {
            sel -= 1;
        }
        selok = false;
        for(itr = 0; itr < devs.size(); itr++)
        {
            if(devs[itr] == sel)
            {
                selok = true;
                break;
            }
        }
        if(selok)
        {
            break;
        } else {
            std::cout << COLOR_RED;
            std::cout << "Invalid device number, try again : ";
            std::cout << COLOR_RESET;
        }
    }

    if(sel == 255)
    {
        return false;
    } else {
        if(!h.openDevice(sel))
        {
            std::cout << COLOR_RED;
            std::cout << "Error opening block device" << std::endl << std::endl;
            std::cout << COLOR_RESET;
            return false;
        }
    }

    return true;
}

bool openPartition(void)
{
    int i;
    partition_info pi;
    std::string pis;
    size_info sii;
    std::vector<UBYTE> parts;
    UQWORD sizeb;
    UBYTE sel;
    bool selok;

    std::cout << std::setw(3) << std::left << "#";
    std::cout << std::setw(5) << std::left << "Boot";
    std::cout << std::setw(8) << std::left << "Hidden";
    std::cout << std::setw(20) << std::left << "Sector";
    std::cout << std::setw(20) << std::left << "Sectors";
    std::cout << std::setw(15) << std::left << "Description";
    std::cout << std::setw(15) << std::left << "File system";
    std::cout << std::setw(20) << std::left << "Size";
    std::cout << std::endl;
    std::cout << "---------------------------------------------------------------------------------------------" << std::endl;

    for(i = 0; i < 4; i++)
    {
        h.getPartitionInfo(static_cast<UBYTE>(i), pi);
        if(pi.type == 0x00)
        {
            std::cout << COLOR_RED;
            std::cout << std::setw(3) << std::left << "-  ";
        } else {
            if(pi.bootsector && ((pi.fs == FS_FAT12) || (pi.fs == FS_FAT16) || (pi.fs == FS_FAT32)))
            {
                std::cout << COLOR_GREEN;
                std::cout << std::setw(3) << std::left << i + 1;
                parts.push_back(static_cast<UBYTE>(i + 1));
            } else {
                std::cout << COLOR_RED;
                std::cout << std::setw(3) << std::left << "-  ";
            }
        }
        if(pi.bootable)
        {
            std::cout << std::setw(5) << std::left << "Yes";
        } else {
            std::cout << std::setw(5) << std::left << "No";
        }
        if(pi.hidden)
        {
            std::cout << std::setw(8) << std::left << "Yes";
        } else {
            std::cout << std::setw(8) << std::left << "No";
        }
        std::cout << std::setw(20) << std::left << pi.startblock;
        std::cout << std::setw(20) << std::left << pi.nblocks;
        if(pi.type == 0x00)
        {
            std::cout << std::setw(15) << std::left << "Not used";
            std::cout << std::setw(15) << std::left << "        ";
        } else {
            pis = pi.typestring;
            std::cout << std::setw(15) << std::left << pis;
            switch(pi.fs)
            {
                case FS_FAT12: std::cout << std::setw(15) << std::left << "FAT12"; break;
                case FS_FAT16: std::cout << std::setw(15) << std::left << "FAT16"; break;
                case FS_FAT32: std::cout << std::setw(15) << std::left << "FAT32"; break;
                case FS_NTFS:  std::cout << std::setw(15) << std::left << "NTFS"; break;
                case FS_EXFAT: std::cout << std::setw(15) << std::left << "EXFAT"; break;
                case FS_EXT:   std::cout << std::setw(15) << std::left << "EXT"; break;
                default:       std::cout << std::setw(15) << std::left << "Unknown"; break;
            }
        }

        sizeb = static_cast<UQWORD>(pi.nblocks) * hi.blocksize;

        ui.getSize(sizeb, sii);

        switch(sii.type)
        {
            case SIZE_BYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " B" << std::endl;
                break;
            }
            case SIZE_KBYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " KB" << std::endl;
                break;
            }
            case SIZE_MBYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " MB" << std::endl;
                break;
            }
            case SIZE_GBYTE:
            {
                std::cout << std::fixed << std::setprecision(1) << sii.size << " GB" << std::endl;
                break;
            }
        }
    }

    std::cout << COLOR_RESET << std::endl;

    if(parts.empty())
    {
        std::cout << COLOR_RED;
        std::cout << "No supported partitions available" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return false;
    }

    std::cout << "Select partition : ";

    while(1)
    {
        sel = ui.inputSelection();
        selok = false;
        for(size_t idx = 0; idx < parts.size(); idx++)
        {
            if(parts[idx] == sel)
            {
                selok = true;
                break;
            }
        }
        if(selok)
        {
            break;
        } else {
            std::cout << COLOR_RED;
            std::cout << "Invalid partition number, try again : ";
            std::cout << COLOR_RESET;
        }
    }

    if(!h.openPartition(sel - 1))
    {
        std::cout << COLOR_RED;
        std::cout << "Error opening partition" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return false;
    }

    std::cout << std::endl;

    return true;
}

void cleanup(void)
{
    if(fat != nullptr)
    {
        delete fat;
        fat = nullptr;
    }
}
