/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: commands.cpp
 *  Befehls-Funktionen, bei deiteisystem-spezifischen Befehlen Aufruf der entsprechenden Funktion
 *  in FScom.cpp
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizenz, siehe license.txt
 *
 ***************************************************************************************************************/

#include "include/commands.h"

extern hal 						h;
extern fat_driver 				*fat;
extern filter                 	fltr;
extern find                 	fnd;
extern user_interface       	ui;
extern linux_interface      	lin;
extern fat_info             	fi;
extern hal_info             	hi;
extern source_info          	si;
extern collection           	coll;

extern std::vector<std::string> recurdirs;
extern bool recur;

extern UBYTE               		sourceid;
extern std::string          	filename;
extern UQWORD               	offset;
extern bool                 	scan;
extern UBYTE                	format;
extern UQWORD               	clastunf;

extern std::string          	path;
extern std::string          	pathext;
extern std::string          	pathrec;
extern std::string          	fnoutput;
extern bool                 	fout;

void commandHelp(std::vector<std::string> &command)
{
    if(command.size() < 2)
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Commands - " << APP_NAME << " " << APP_VERSION << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << COLOR_BLUE << "Navigation" << COLOR_RESET << std::endl;
        std::cout << "   cd                     Change directory" << std::endl;
        std::cout << "   dir                    List directory" << std::endl;
        std::cout << "   exit                   Exit program" << std::endl;
        std::cout << COLOR_BLUE << "Files" << COLOR_RESET << std::endl;
        std::cout << "   chain                  List cluster chains" << std::endl;
        std::cout << "   slack                  Scan/show file slack" << std::endl;
        std::cout << "   fext                   Extract files/slack" << std::endl;
        std::cout << "   frec                   Recover erased files by entry" << std::endl;
        std::cout << COLOR_BLUE << "Clusters" << COLOR_RESET << std::endl;
        std::cout << "   cluster                Show cluster state and HEX-Dumb" << std::endl;
        std::cout << "   map                    Show cluster map" << std::endl;
        std::cout << "   scan                   Find data in clusters" << std::endl;
        std::cout << COLOR_BLUE << "Tools" << COLOR_RESET << std::endl;
        std::cout << "   snap                   Short list of all sub-directories" << std::endl;
        std::cout << "   report                 Create report files" << std::endl;
        std::cout << "   info                   Show information about data source" << std::endl;
        std::cout << "   clear                  Clear terminal" << std::endl;
        std::cout << "   echo                   Print a string" << std::endl;
        std::cout << "   help                   This page" << std::endl;
        std::cout << COLOR_BLUE << "Settings" << COLOR_RESET << std::endl;
        std::cout << "   filter                 Show/set current filter configuration" << std::endl;
        std::cout << "   path                   Show/set current base path" << std::endl;
        std::cout << "   find                   Show/set kind of data you are searching for" << std::endl;
        std::cout << "   fout                   Show/set output into file configuration" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "Use help COMMAND for datails" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "exit")
    {
        std::cout << COLOR_RED;
        std::cout << "No further information" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(command[1] == "dir")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command dir" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "dir [-f-t-d-e-l-r]        List all files and directories" << std::endl;
        std::cout << "dir [-f-t-d-e-l-r] NAME   List file or directory NAME" << std::endl << std::endl;
        std::cout << "-f                        Forensic view (cluster,overlapping sectors)" << std::endl;
        std::cout << "-t                        Time stamps (creation,modification,access)" << std::endl;
        std::cout << "-d                        Directories only" << std::endl;
        std::cout << "-e                        Erased files only" << std::endl;
        std::cout << "-l                        List LFN-Entries too" << std::endl;
        std::cout << "-r                        Include sub directories" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "cd")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command cd" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "cd /                      Change to root directory" << std::endl;
        std::cout << "cd ..                     Change to previous directory" << std::endl;
        std::cout << "cd PATH                   Change to PATH" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "chain")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command chain" << COLOR_RESET << std::endl;
        std::cout << "--------------------------------------------------------------------------------" << std::endl;
        std::cout << "chain [-r]                 List cluster chains of all files in current directory" << std::endl;
        std::cout << "chain [-r] NAME            List cluster chain of file or directory NAME" << std::endl << std::endl;
        std::cout << "-r                         Include sub directories" << std::endl;
        std::cout << "--------------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "slack")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command slack" << COLOR_RESET << std::endl;
        std::cout << "------------------------------------------------------------------------------------" << std::endl;
        std::cout << "slack [-r]                Scan overlapping sectors of all files in current directory" << std::endl;
        std::cout << "slack NAME                Show overlapping sectors of file NAME as HEX-Dumb" << std::endl << std::endl;
        std::cout << "-r                        Include sub directories" << std::endl;
        std::cout << "------------------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "cluster")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command cluster" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "cluster CLUSTER           Show state and HEX-Dumb of cluster CLUSTER" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "map")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command map" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "map [-LINES] CLUSTER      Show cluster map starting with cluster CLUSTER" << std::endl;
        std::cout << "map [-LINES] -n NAME      Show cluster map starting with first sector of" << std::endl;
        std::cout << "                          file or directory NAME" << std::endl << std::endl;
        std::cout << "LINES                     Number of lines to show (Default: 40)" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "fext")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command fext" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "fext [-s-a-r]             Extract all files in current directory" << std::endl;
        std::cout << "fext [-s-a-r] NAME        Extract file NAME" << std::endl << std::endl;
        std::cout << "-s                        Slack only" << std::endl;
        std::cout << "-a                        Files and slack" << std::endl;
        std::cout << "                          (Default: Files only)" << std::endl;
        std::cout << "-r                        Include sub directories" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "frec")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command frec" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "frec [-r]                 Recover all erased files in current directory" << std::endl;
        std::cout << "frec [-r] NAME            Recover erased file NAME" << std::endl << std::endl;
        std::cout << "-r                        Include sub directories" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "snap")
    {
        std::cout << COLOR_RED;
        std::cout << "No further information" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(command[1] == "info")
    {
        std::cout << COLOR_RED;
        std::cout << "No further information" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(command[1] == "clear")
    {
        std::cout << COLOR_RED;
        std::cout << "No further information" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(command[1] == "help")
    {
        std::cout << COLOR_RED;
        std::cout << "No further information" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(command[1] == "echo")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command echo" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << "echo STRING" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "filter")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command filter" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << COLOR_BLUE << "Format DATE                    YYYY:MM:DD" << COLOR_RESET << std::endl << std::endl;
        std::cout << "filter                         Show current configuration" << std::endl;
        std::cout << "filter -d                      Disable all filters" << std::endl;
        std::cout << "filter -d cluster              Disable filter cluster" << std::endl;
        std::cout << "filter -d size                 Disable filter size" << std::endl;
        std::cout << "filter -d date                 Disable filter date" << std::endl;
        std::cout << "filter cluster =CLUSTER        Set filter cluster (equal)" << std::endl;
        std::cout << "filter cluster <CLUSTER        Set filter cluster (smaller)" << std::endl;
        std::cout << "filter cluster >CLUSTER        Set filter cluster (bigger)" << std::endl;
        std::cout << "filter cluster CLUSTER-CLUSTER Set filter cluster (range)" << std::endl;
        std::cout << "filter size =SIZE              Set filter size (equal)" << std::endl;
        std::cout << "filter size <SIZE              Set filter size (smaller)" << std::endl;
        std::cout << "filter size >SIZE              Set filter size (bigger)" << std::endl;
        std::cout << "filter size SIZE-SIZE          Set filter size (range)" << std::endl;
        std::cout << "filter date =DATE              Set filter date (equal)" << std::endl;
        std::cout << "filter date <DATE              Set filter date (smaller)" << std::endl;
        std::cout << "filter date >DATE              Set filter date (bigger)" << std::endl;
        std::cout << "filter date DATE-DATE          Set filter date (range)" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "path")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command path" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;

        std::cout << "path                           Show current configuration" << std::endl;
        std::cout << "path PATH                      Set base path to PATH" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    if(command[1] == "find")
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "Command find" << COLOR_RESET << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;

        std::cout << "find                           Show current configuration" << std::endl;
        std::cout << "find -h VALUE                  Set to hex value VALUE (e.g. ffd8)" << std::endl;
        std::cout << "find -a STRING                 Set to ASCII string STRING (e.g. hello)" << std::endl;
        std::cout << "find -ul STRING                Set to unicode string STRING (e.g. hello)" << std::endl;
        std::cout << "                               (Little-Endian-Format)" << std::endl;
        std::cout << "find -ub STRING                Set to unicode string STRING (e.g. hello)" << std::endl;
        std::cout << "                               (Big-Endian-Format)" << std::endl;
        std::cout << "find -t NAME                   Set to tag name NAME (e.g. jpg:footer)" << std::endl;
        std::cout << "                               (See help tags)" << std::endl;
        std::cout << "-----------------------------------------------------------------------------" << std::endl;
        std::cout << std::endl;
        return;
    }

    std::cout << COLOR_RED;
    std::cout << "Unknown command " << command[1] << std::endl << std::endl;
    std::cout << COLOR_RESET;
}

void commandInfo(void)
{
    std::cout << std::endl;
    std::cout << COLOR_BLUE;
    std::cout << APP_NAME << " " << APP_VERSION << std::endl;
    std::cout << COLOR_RESET;
    std::cout << "-----------------------------------------------------------------------------" << std::endl;
    std::cout << COLOR_BLUE << "Source                  " << COLOR_RESET;
    switch(si.type)
    {
        case SRC_IMAGE:
        {
            std::cout << "Image file" << std::endl;
            break;
        }
        case SRC_DEVICE:
        {
            std::cout << "Block device" << std::endl;
            break;
        }
    }
    std::cout << COLOR_BLUE << "Name                    " << COLOR_RESET << si.name << std::endl;
    std::cout << COLOR_BLUE << "Offset                  " << COLOR_RESET << si.offset << std::endl;
    std::cout << COLOR_BLUE << "Type                    " << COLOR_RESET;
    switch(si.dtype)
    {
        case DEVICE_PARTS:
        {
            std::cout << "MBR" << std::endl;
            if(si.partitionopen) std::cout << COLOR_BLUE << "Partition               " << COLOR_RESET << (int)(si.partition + 1) << std::endl;
            break;
        }
        case DEVICE_VOLUME:
        {
            std::cout << "Volume" << std::endl;
            break;
        }
    }
    std::cout << COLOR_BLUE << "Blocks                  " << COLOR_RESET << si.cur_nblocks << std::endl;
    std::cout << COLOR_BLUE << "File system             " << COLOR_RESET;
    switch(si.fs)
    {
        case FS_FAT12:
        {
            std::cout << "FAT12" << std::endl;
            std::cout << COLOR_BLUE << "Sectors per cluster     " << COLOR_RESET << (int)fi.secsperclu << std::endl;
            std::cout << COLOR_BLUE << "Reserved sectors        " << COLOR_RESET << fi.nrsecs<< std::endl;
            std::cout << COLOR_BLUE << "Sectors per FAT         " << COLOR_RESET << fi.nsecsperfat << std::endl;
            std::cout << COLOR_BLUE << "FATs                    " << COLOR_RESET << (int)fi.nfats << std::endl;
            std::cout << COLOR_BLUE << "Max. root entries       " << COLOR_RESET << fi.nrootents << std::endl;
            std::cout << COLOR_BLUE << "Sectors                 " << COLOR_RESET << fi.nsecs << std::endl;
            std::cout << COLOR_BLUE << "Clusters                " << COLOR_RESET << fi.nclusters << std::endl;
            std::cout << COLOR_BLUE << "Free clusters           " << COLOR_RESET << fi.nfreeclusters;
            std::cout << " (" << (fi.nfreeclusters / ((fi.nclusters + 1) / 100)) << "%)" << std::endl;
            if(fi.clastalloc) std::cout << COLOR_BLUE << "Last alloc. cluster   " << COLOR_RESET << fi.clastalloc << std::endl;
            if(fi.formatted) {std::cout << COLOR_BLUE << "Formatted             " << COLOR_RESET << "Yes" << std::endl;}
            else {std::cout << "Formatted           : " << "No" << std::endl;}
            break;
        }
        case FS_FAT16:
        {
            std::cout << "FAT16" << std::endl;
            std::cout << COLOR_BLUE << "Sectors per cluster     " << COLOR_RESET << (int)fi.secsperclu << std::endl;
            std::cout << COLOR_BLUE << "Reserved sectors        " << COLOR_RESET << fi.nrsecs<< std::endl;
            std::cout << COLOR_BLUE << "Sectors per FAT         " << COLOR_RESET << fi.nsecsperfat << std::endl;
            std::cout << COLOR_BLUE << "FATs                    " << COLOR_RESET << (int)fi.nfats << std::endl;
            std::cout << COLOR_BLUE << "Max. root entries       " << COLOR_RESET << fi.nrootents << std::endl;
            std::cout << COLOR_BLUE << "Sectors                 " << COLOR_RESET << fi.nsecs << std::endl;
            std::cout << COLOR_BLUE << "Clusters                " << COLOR_RESET << fi.nclusters << std::endl;
            std::cout << COLOR_BLUE << "Free clusters           " << COLOR_RESET << fi.nfreeclusters;
            std::cout << " (" << (fi.nfreeclusters / ((fi.nclusters + 1) / 100)) << "%)" << std::endl;
            if(fi.clastalloc) std::cout << COLOR_BLUE << "Last alloc. cluster   " << COLOR_RESET << fi.clastalloc << std::endl;
            if(fi.formatted) {std::cout << COLOR_BLUE << "Formatted             " << COLOR_RESET << "Yes" << std::endl;}
            else {std::cout << "Formatted           : " << "No" << std::endl;}
            break;
        }
        case FS_FAT32:
        {
            std::cout << "FAT32" << std::endl;
            std::cout << COLOR_BLUE << "Sectors per cluster     " << COLOR_RESET << (int)fi.secsperclu << std::endl;
            std::cout << COLOR_BLUE << "Reserved sectors        " << COLOR_RESET << fi.nrsecs<< std::endl;
            std::cout << COLOR_BLUE << "Sectors per FAT         " << COLOR_RESET << fi.nsecsperfat32 << std::endl;
            std::cout << COLOR_BLUE << "FATs                    " << COLOR_RESET << (int)fi.nfats << std::endl;
            std::cout << COLOR_BLUE << "Sectors                 " << COLOR_RESET << fi.nsecs32 << std::endl;
            std::cout << COLOR_BLUE << "Clusters                " << COLOR_RESET << fi.nclusters << std::endl;
            std::cout << COLOR_BLUE << "Free clusters           " << COLOR_RESET << fi.nfreeclusters;
            std::cout << " (" << (fi.nfreeclusters / ((fi.nclusters + 1) / 100)) << "%)" << std::endl;
            if(fi.clastalloc) std::cout << COLOR_BLUE << "Last alloc. cluster     " << COLOR_RESET << fi.clastalloc << std::endl;
            std::cout << COLOR_BLUE << "Cluster root            " << COLOR_RESET << fi.rootclu32 << std::endl;
            if(fi.formatted) {std::cout << COLOR_BLUE << "Formatted               " << "Yes" << std::endl;}
            else {std::cout << COLOR_BLUE << "Formatted               " << COLOR_RESET << "No" << std::endl;}
            break;
        }
    }

    std::cout << "-----------------------------------------------------------------------------" << std::endl;
    std::cout << std::endl;
}

void commandChain(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatChain(command);
            break;
        }
        case FS_FAT16:
        {
            fatChain(command);
            break;
        }
        case FS_FAT32:
        {
            fatChain(command);
            break;
        }

    }
}

void commandCd(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatCd(command);
            break;
        }
        case FS_FAT16:
        {
            fatCd(command);
            break;
        }
        case FS_FAT32:
        {
            fatCd(command);
            break;
        }
    };
}

void commandRecur(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatRecur(command);
            break;
        }
        case FS_FAT16:
        {
            fatRecur(command);
            break;
        }
        case FS_FAT32:
        {
            fatRecur(command);
            break;
        }
    }
}

void commandDir(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatDir(command);
            break;
        }
        case FS_FAT16:
        {
            fatDir(command);
            break;
        }
        case FS_FAT32:
        {
            fatDir(command);
            break;
        }
    }
}

void commandCluster(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatCluster(command);
            break;
        }
        case FS_FAT16:
        {
            fatCluster(command);
            break;
        }
        case FS_FAT32:
        {
            fatCluster(command);
            break;
        }
    }
}

void commandMap(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatMap(command);
            break;
        }
        case FS_FAT16:
        {
            fatMap(command);
            break;
        }
        case FS_FAT32:
        {
            fatMap(command);
            break;
        }
    }
}

void commandSlack(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatSlack(command);
            break;
        }
        case FS_FAT16:
        {
            fatSlack(command);
            break;
        }
        case FS_FAT32:
        {
            fatSlack(command);
            break;
        }
    }
}

void commandExtract(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatExtract(command);
            break;
        }
        case FS_FAT16:
        {
            fatExtract(command);
            break;
        }
        case FS_FAT32:
        {
            fatExtract(command);
            break;
        }
    }
}

void commandRecover(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatRecover(command);
            break;
        }
        case FS_FAT16:
        {
            fatRecover(command);
            break;
        }
        case FS_FAT32:
        {
            fatRecover(command);
            break;
        }
    }
}

void commandScan(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatScan(command);
            break;
        }
        case FS_FAT16:
        {
            fatScan(command);
            break;
        }
        case FS_FAT32:
        {
            fatScan(command);
            break;
        }
    }
}

void commandSnap(std::vector<std::string> &command)
{
    switch(fi.fs)
    {
        case FS_FAT12:
        {
            fatSnap(command);
            break;
        }
        case FS_FAT16:
        {
            fatSnap(command);
            break;
        }
        case FS_FAT32:
        {
            fatSnap(command);
            break;
        }
    }
}

void commandPath(std::vector<std::string> &command)
{
    std::string path;
    std::string path_main;
    std::string path_ext;
    std::string path_rec;

    lin.getPathMain(path_main);
    lin.getPathExt(path_ext);
    lin.getPathRec(path_rec);

    if(command.size() < 2)
    {
        std::cout << COLOR_BLUE << "Base path      " << COLOR_RESET << path_main<< std::endl;
        std::cout << COLOR_BLUE << "Extract files  " << COLOR_RESET << path_ext << std::endl;
        std::cout << COLOR_BLUE << "Recover flies  " << COLOR_RESET << path_rec << std::endl << std::endl;
    } else {
        path = command[1];
        if(path[path.size()-1] != '/') path += "/";
        if(!lin.setPathMain(path))
        {
            std::cout << COLOR_RED << "Error creating path " << path << COLOR_RESET << std::endl << std::endl;
        }
    }

}

void commandFout(std::vector<std::string> &command)
{
    std::string opath;
    std::string path;

    if(command.size() < 2)
    {
        std::cout << "Output file     : "    << fnoutput << std::endl;
        std::cout << "Output into file: ";
        if(fout) {std::cout << "Enabled " << std::endl << std::endl;}
        else {std::cout << "Disabled" << std::endl << std::endl;}
    } else {
        if(command[1] == "on")
        {
            fout = true;
            std::cout << "Output into file " << fnoutput << " enabled" << std::endl;
            opath = path + fnoutput;
            ui.enableFout(opath);
            return;
        }
        if(command[1] == "off")
        {
            fout = false;
            ui.disableFout();
            std::cout << "Output into file disabled" << std::endl;
            return;
        }
        fnoutput = command[1];
        std::cout << "Output file set to " << fnoutput << std::endl;
    }
}

void commandEcho(std::vector<std::string> &command)
{
    UWORD itr;
    std::string lineout;

    if(command.size() < 2)
    {
        std::cout << std::endl;
    } else {
        lineout = command[1];
        for(itr = 2;itr < command.size();++itr)
        {
            lineout += ' ';
            lineout += command[itr];
        }
        std::cout << lineout << std::endl;
    }
}

void commandReport(void)
{
    ui.addCommand("fout snap.txt");
    ui.addCommand("fout on");
    ui.addCommand("echo");
    ui.addCommand("echo ----------------------------------------FOREX_REPORT--------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo Overview");
    ui.addCommand("echo");
    ui.addCommand("echo ------------------------------------------------------------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo");
    ui.addCommand("info");
    ui.addCommand("snap");
    ui.addCommand("fout off");

    ui.addCommand("fout erased.txt");
    ui.addCommand("fout on");
    ui.addCommand("echo");
    ui.addCommand("echo ----------------------------------------FOREX_REPORT--------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo Erased");
    ui.addCommand("echo");
    ui.addCommand("echo ------------------------------------------------------------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo");
    ui.addCommand("info");
    ui.addCommand("dir -r -e -f");
    ui.addCommand("fout off");

    ui.addCommand("fout chains.txt");
    ui.addCommand("fout on");
    ui.addCommand("echo");
    ui.addCommand("echo ----------------------------------------FOREX_REPORT--------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo Chains");
    ui.addCommand("echo");
    ui.addCommand("echo ------------------------------------------------------------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo");
    ui.addCommand("info");
    ui.addCommand("chain -r");
    ui.addCommand("fout off");

    ui.addCommand("fout slack.txt");
    ui.addCommand("fout on");
    ui.addCommand("echo");
    ui.addCommand("echo ----------------------------------------FOREX_REPORT--------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo Slack");
    ui.addCommand("echo");
    ui.addCommand("echo ------------------------------------------------------------------------------------------------------");
    ui.addCommand("echo");
    ui.addCommand("echo");
    ui.addCommand("info");
    ui.addCommand("slack -r");
    ui.addCommand("fout off");

    ui.addCommand("echo");
}

void commandFilter(std::vector<std::string> &command)
{
    if(command.size() < 2)
    {
        fltr.coutFilter();
        std::cout << std::endl;
        return;
    } else {
        if(command[1] == "-d")
        {
            if(command.size() > 2)
            {
                if(command[2] == "cluster")
                {
                    fltr.resetCluster();
                    return;
                }
                if(command[2] == "size")
                {
                    fltr.resetSize();
                    return;
                }
                if(command[2] == "date")
                {
                    fltr.resetDate();
                    return;
                }
            } else {
                fltr.resetAll();
                return;
            }
        }
        if(command[1] == "cluster")
        {
            if(command.size() > 2)
            {
                if(fltr.setCluster(command[2])) return;
            }
        }
        if(command[1] == "size")
        {
            if(command.size() > 2)
            {
                if(fltr.setSize(command[2])) return;
            }
        }
        if(command[1] == "date")
        {
            if(command.size() > 2)
            {
                if(fltr.setDate(command[2])) return;
            }
        }
    }

    std::cout << COLOR_RED;
    std::cout << "Invalid parameter list" << std::endl << std::endl;
    std::cout << COLOR_RESET;

    ui.addCommand("help filter");
}

void commandFind(std::vector<std::string> &command)
{
    UBYTE findmode;
    UWORD itr;
    std::string value;

    if(command.size() < 2)
    {
        findmode = fnd.getMode();
        std::cout << COLOR_BLUE;
        std::cout << "Current setting  ";
        std::cout << COLOR_RESET;
        switch(findmode)
        {
            case FND_DATA:
            {
                std::cout << "Data clusters" << std::endl << std::endl;
                break;
            }
            case FND_EMPTY:
            {
                std::cout << "Empty clusters" << std::endl << std::endl;
                break;
            }
            case FND_HEX:
            {
                std::cout << "HEX-Value ";
                std::cout << '"';
                fnd.coutValue();
                std::cout << '"';
                std::cout << std::endl << std::endl;
                break;
            }
            case FND_UNILEF:
            {
                std::cout << "UTF16-String (LEF) ";
                std::cout << '"';
                fnd.coutValue();
                std::cout << '"';
                std::cout << std::endl << std::endl;
                break;
            }
            case FND_UNIBEF:
            {
                std::cout << "UTF16-String (BEF) ";
                std::cout << '"';
                fnd.coutValue();
                std::cout << '"';
                std::cout << std::endl << std::endl;
                break;
            }
            case FND_ASCII:
            {
                std::cout << "ASCII-String ";
                std::cout << '"';
                fnd.coutValue();
                std::cout << '"';
                std::cout << std::endl << std::endl;
                break;
            }
        }
        return;
    }

    if(command.size() == 2)
    {
        if(command[1] == "-d")
        {
            fnd.setMode(FND_DATA,command[1]);
            return;
        }
        if(command[1] == "-e")
        {
            fnd.setMode(FND_EMPTY,command[1]);
            return;
        }

        std::cout << COLOR_RED;
        std::cout << "Invalid parameter list" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        ui.addCommand("help find");

        return;
    }

    for(itr = 2;itr < command.size();itr++) {value += command[itr]; value.push_back(' ');}
    value.pop_back();

    if( (command[1] == "-h") )
    {
        if(fnd.setMode(FND_HEX,value)) return;
    }

    if( (command[1] == "-a") )
    {
        if(fnd.setMode(FND_ASCII,value)) return;
    }

    if( (command[1] == "-ul") )
    {
        if(fnd.setMode(FND_UNILEF,value)) return;
    }

    if( (command[1] == "-ub") )
    {
        if(fnd.setMode(FND_UNIBEF,value)) return;
    }

    if( (command[1] == "-t") )
    {
        // =====================================================================
        // 1. GRAFIK- & BILDFORMATE
        // =====================================================================

        // --- JPEG (ISO/IEC 10918-1 / ITU-T T.81) ---
        if(value == "jpg:magic")      {ui.addCommand("find -h ffd8"); return;} // Start of Image (Magic)
        if(value == "jpg:footer")     {ui.addCommand("find -h ffd9"); return;} // End of Image (Footer)
        if(value == "jpg:sos")        {ui.addCommand("find -h ffda"); return;} // Start of Scan (Bilddaten)
        if(value == "jpg:dqt")        {ui.addCommand("find -h ffdb"); return;} // Define Quantization Table
        if(value == "jpg:dnl")        {ui.addCommand("find -h ffdc"); return;} // Define Number of Lines
        if(value == "jpg:dri")        {ui.addCommand("find -h ffdd"); return;} // Define Restart Interval
        if(value == "jpg:dhp")        {ui.addCommand("find -h ffde"); return;} // Define Hierarchical Progression
        if(value == "jpg:exp")        {ui.addCommand("find -h ffdf"); return;} // Expand Reference Component
        if(value == "jpg:sof0")       {ui.addCommand("find -h ffc0"); return;} // Start of Frame (Baseline DCT)
        if(value == "jpg:sof1")       {ui.addCommand("find -h ffc1"); return;} // Start of Frame (Extended Sequential DCT)
        if(value == "jpg:sof2")       {ui.addCommand("find -h ffc2"); return;} // Start of Frame (Progressive DCT)
        if(value == "jpg:sof3")       {ui.addCommand("find -h ffc3"); return;} // Start of Frame (Lossless)
        if(value == "jpg:dht")        {ui.addCommand("find -h ffc4"); return;} // Define Huffman Table
        if(value == "jpg:app0")       {ui.addCommand("find -h ffe0"); return;} // JFIF / JFXX Header
        if(value == "jpg:app1")       {ui.addCommand("find -h ffe1"); return;} // EXIF / XMP Metadaten
        if(value == "jpg:app2")       {ui.addCommand("find -h ffe2"); return;} // ICC Farbprofil / FlashPix
        if(value == "jpg:app12")      {ui.addCommand("find -h ffec"); return;} // Picture Info / Ducky
        if(value == "jpg:app13")      {ui.addCommand("find -h ffed"); return;} // Photoshop IRB / IPTC
        if(value == "jpg:app14")      {ui.addCommand("find -h ffee"); return;} // Adobe Copyright / Transform
        if(value == "jpg:com")        {ui.addCommand("find -h fffe"); return;} // Comment

        // --- PNG (ISO/IEC 15948) ---
        if(value == "png:magic")      {ui.addCommand("find -h 89504e470d0a1a0a"); return;} // PNG Header Signatur
        if(value == "png:ihdr")       {ui.addCommand("find -a IHDR"); return;} // Image Header
        if(value == "png:plte")       {ui.addCommand("find -a PLTE"); return;} // Palette
        if(value == "png:idat")       {ui.addCommand("find -a IDAT"); return;} // Image Data
        if(value == "png:footer")     {ui.addCommand("find -a IEND"); return;} // Image Trailer (Footer)
        if(value == "png:text")       {ui.addCommand("find -a tEXt"); return;} // Unkomprimierter Text
        if(value == "png:ztxt")       {ui.addCommand("find -a zTXt"); return;} // Komprimierter Text
        if(value == "png:itxt")       {ui.addCommand("find -a iTXt"); return;} // Internationaler Text (UTF-8)
        if(value == "png:time")       {ui.addCommand("find -a tIME"); return;} // Letzte Aenderung (Zeitstempel)
        if(value == "png:exif")       {ui.addCommand("find -a eXIf"); return;} // EXIF Metadaten
        if(value == "png:phys")       {ui.addCommand("find -a pHYs"); return;} // Physische Pixeldimensionen
        if(value == "png:gama")       {ui.addCommand("find -a gAMA"); return;} // Image Gamma
        if(value == "png:iccp")       {ui.addCommand("find -a iCCP"); return;} // Embedded ICC Profile

        // --- GIF & BMP & TIFF & WEBP ---
        if(value == "gif:magic")      {ui.addCommand("find -a GIF8"); return;}   // GIF87a Header
        if(value == "gif:footer")     {ui.addCommand("find -h 003b"); return;}     // GIF Dateiende
        if(value == "bmp:magic")      {ui.addCommand("find -h 424d"); return;}     // Bitmap Header (BM)
        if(value == "tiffle:magic")   {ui.addCommand("find -h 49492a00"); return;} // TIFF Little Endian (II*)
        if(value == "tiffbe:magic")   {ui.addCommand("find -h 4d4d002a"); return;} // TIFF Big Endian (MM*)
        if(value == "webp:vp8")       {ui.addCommand("find -a WEBPVP8"); return;}  // WebP Chunk

        // =====================================================================
        // 2. DOKUMENTE & DATENBANKEN
        // =====================================================================

        // --- PDF ---
        if(value == "pdf:magic")      {ui.addCommand("find -a %PDF-"); return;}    // PDF Header
        if(value == "pdf:footer")     {ui.addCommand("find -a %%EOF"); return;}    // End of File
        if(value == "pdf:obj")        {ui.addCommand("find -a endobj"); return;}   // Objekt-Ende
        if(value == "pdf:stream")     {ui.addCommand("find -a stream"); return;}   // Datenstrom-Beginn
        if(value == "pdf:endstream")  {ui.addCommand("find -a endstream"); return;}// Datenstrom-Ende
        if(value == "pdf:xref")       {ui.addCommand("find -a xref"); return;}     // Cross-Reference Table
        if(value == "pdf:trailer")    {ui.addCommand("find -a trailer"); return;}  // Trailer Dictionary
        if(value == "pdf:startxref")  {ui.addCommand("find -a startxref"); return;}// StartXRef Offset

        // --- Datenbanken & Office ---
        if(value == "sqlite:magic")   {ui.addCommand("find -a SQLite format 3"); return;} // SQLite 3 Header
        if(value == "ole:magic")      {ui.addCommand("find -h d0cf11e0a1b11ae1"); return;} // MS Office Legacy (DOC/XLS/PPT/MSG)
        if(value == "rtf:magic")      {ui.addCommand("find -a {\\rtf1"); return;}        // Rich Text Format Header

        // =====================================================================
        // 3. AUDIO & VIDEO (CONTAINER & ATOMS)
        // =====================================================================

        // --- RIFF (WAV, AVI, WebP) ---
        if(value == "riff:magic")     {ui.addCommand("find -a RIFF"); return;}     // RIFF Container Header
        if(value == "wav:fmt")        {ui.addCommand("find -a WAVEfmt"); return;}  // WAV Format Chunk
        if(value == "avi:hdrl")       {ui.addCommand("find -a AVI LIST"); return;} // AVI Header List

        // --- ISO Base Media File Format (MP4, MOV, M4A, 3GP) ---
        if(value == "mp4:ftyp")       {ui.addCommand("find -a ftyp"); return;}     // File Type Box
        if(value == "mp4:moov")       {ui.addCommand("find -a moov"); return;}     // Movie Box (Metadaten)
        if(value == "mp4:mdat")       {ui.addCommand("find -a mdat"); return;}     // Media Data Box (Audio/Video Streams)
        if(value == "mp4:mvhd")       {ui.addCommand("find -a mvhd"); return;}     // Movie Header Box
        if(value == "mp4:trak")       {ui.addCommand("find -a trak"); return;}     // Track Box
        if(value == "mp4:udta")       {ui.addCommand("find -a udta"); return;}     // User Data Box (Kamera/GPS Infos)
        if(value == "mp4:free")       {ui.addCommand("find -a free"); return;}     // Free Space Box

        // --- Audio & Video Sonstige (MP3, OGG, FLAC, MKV) ---
        if(value == "mp3:id3v2")      {ui.addCommand("find -a ID3"); return;}          // MP3 ID3v2 Tag Header
        if(value == "mp3:id3v1")      {ui.addCommand("find -a TAG"); return;}          // MP3 ID3v1 Tag Footer
        if(value == "mp3:sync")       {ui.addCommand("find -h fffb"); return;}         // MP3 MPEG-1 Layer 3 Frame Sync
        if(value == "ogg:magic")      {ui.addCommand("find -a OggS"); return;}         // Ogg Container Page Header
        if(value == "flac:magic")     {ui.addCommand("find -a fLaC"); return;}         // FLAC Stream Marker
        if(value == "mkv:ebml")       {ui.addCommand("find -h 1a45dfa3"); return;}     // Matroska / WebM EBML Header

        // =====================================================================
        // 4. E-MAIL & ARCHIVE
        // =====================================================================

        // --- E-Mail & Messaging ---
        if(value == "pst:magic")      {ui.addCommand("find -h 2142444e"); return;}     // MS Outlook PST/OST (!BDN)
        if(value == "eml:from")       {ui.addCommand("find -a From: "); return;}       // E-Mail Header From
        if(value == "eml:received")   {ui.addCommand("find -a Received: "); return;}   // E-Mail Routing Header
        if(value == "eml:msgid")      {ui.addCommand("find -a Message-ID:"); return;}  // E-Mail Message-ID
        if(value == "mbox:from")      {ui.addCommand("find -a From "); return;}        // MBOX Nachrichten-Trenner

        // --- Archive & Kompression ---
        if(value == "zip:lfh")        {ui.addCommand("find -h 504b0304"); return;}     // ZIP Local File Header (auch DOCX/APK/JAR)
        if(value == "zip:cdh")        {ui.addCommand("find -h 504b0102"); return;}     // ZIP Central Directory Header
        if(value == "zip:eocd")       {ui.addCommand("find -h 504b0506"); return;}     // ZIP End of Central Directory
        if(value == "zip:empty")      {ui.addCommand("find -h 504b050600000000"); return;} // Leeres ZIP-Archiv
        if(value == "rar:v4")         {ui.addCommand("find -h 526172211a0700"); return;}   // RAR 1.5 - 4.x Header
        if(value == "rar:v5")         {ui.addCommand("find -h 526172211a070100"); return;} // RAR 5.0+ Header
        if(value == "7z:magic")       {ui.addCommand("find -h 377abcaf271c"); return;} // 7-Zip Signatur
        if(value == "gzip:magic")     {ui.addCommand("find -h 1f8b08"); return;}       // GZIP Deflate Header
        if(value == "bzip2:magic")    {ui.addCommand("find -h 425a68"); return;}       // BZIP2 Header (BZh)
        if(value == "xz:magic")       {ui.addCommand("find -h fd377a585a00"); return;} // XZ Utils Header
        if(value == "tar:ustar")      {ui.addCommand("find -a ustar"); return;}        // POSIX TAR Archive Indicator

        // =====================================================================
        // 6. WINDOWS-ARTEFAKTE & EXECUTABLES
        // =====================================================================

        // --- Windows Forensik-Artefakte ---
        if(value == "lnk:magic")      {ui.addCommand("find -h 4c00000001140200"); return;} // Windows Shortcut (LNK) Header + CLSID
        if(value == "pf:mam")         {ui.addCommand("find -h 4d414d04"); return;}         // Windows 10/11 Prefetch (Komprimiert)
        if(value == "pf:scca")        {ui.addCommand("find -a SCCA"); return;}             // Windows XP/7/8 Prefetch (Unkomprimiert)
        if(value == "reg:regf")       {ui.addCommand("find -a regf"); return;}             // Windows Registry Hive Header
        if(value == "reg:hbin")       {ui.addCommand("find -a hbin"); return;}             // Windows Registry Hive Bin
        if(value == "reg:nk")         {ui.addCommand("find -a nk"); return;}               // Registry Named Key Cell
        if(value == "reg:vk")         {ui.addCommand("find -a vk"); return;}               // Registry Value Key Cell
        if(value == "evtx:header")    {ui.addCommand("find -a ElfFile"); return;}          // Windows Event Log (.evtx) Header
        if(value == "evtx:chunk")     {ui.addCommand("find -a ElfChnk"); return;}          // Windows Event Log (.evtx) Chunk
        if(value == "evt:header")     {ui.addCommand("find -a LfLe"); return;}             // Legacy Event Log (.evt) Header
        if(value == "ese:db")         {ui.addCommand("find -h efcdab89"); return;}         // ESE Database (WebCacheV01, SRUM, Windows.edb)
        if(value == "vss:header")     {ui.addCommand("find -h 6b87083876c1484e"); return;} // Volume Shadow Copy Service Header

        // --- Executables & Binaries ---
        if(value == "pe:mz")          {ui.addCommand("find -h 4d5a"); return;}             // Windows EXE/DLL DOS-Header (MZ)
        if(value == "pe:header")      {ui.addCommand("find -h 50450000"); return;}         // Windows PE-Header (PE\0\0)
        if(value == "elf:magic")      {ui.addCommand("find -h 7f454c46"); return;}         // Linux/Unix ELF Executable
        if(value == "macho:64le")     {ui.addCommand("find -h cffaedfe"); return;}         // macOS Mach-O 64-Bit Little Endian
        if(value == "java:class")     {ui.addCommand("find -h cafebabe"); return;}         // Java Class File / Mach-O Universal
        if(value == "dex:magic")      {ui.addCommand("find -a dex\n035"); return;}        // Android Dalvik Executable
    }

    std::cout << COLOR_RED;
    std::cout << "Invalid parameter list" << std::endl << std::endl;
    std::cout << COLOR_RESET;
    ui.addCommand("help find");
}

/*
 * In Planung
 *
void commandCrec(std::vector<std::string> &command)
{
    std::string path;
    std::string fname;
    struct object_info obji;
    std::vector<UQWORD> chain;
    UQWORD cfirst,clast;
    UDWORD itr,itr2;
    UWORD curid = OBJ_UNKNOWN;
    int hfile = -1;

    if(command.size() != 2)
    {
        std::cout << "Invalid parameter list" << std::endl;
        ui.addCommand("help crec");
        return;
    }

    if(!ui.strtoint(command[1],cfirst,clast))
    {
        std::cout << "Invalid parameter list" << std::endl << std::endl;
        ui.addCommand("help crec");
        return;
    }

    lin.getPathRec(path);

    for(;cfirst <= clast;cfirst++)
    {
        if(!fat->freeCluster(cfirst)) continue;
        fat->readCluster(cfirst);
        eo.identObject(fat->getUQWORD(0,0),obji);

        if(obji.id != OBJ_UNKNOWN)
        {
            if(chain.size() && (obji.id < OBJ_FATDIR) )
            {
                fname = path;
                fname += std::to_string(cfirst);
                eo.addExtension(fname,curid);
                eo.coutName(obji.id);
                std::cout << " @ cluster " << cfirst << std::endl;
                hfile = open(fname.c_str(),O_CREAT | O_WRONLY,0777);
                if(hfile == -1)
                {
                    std::cout << " : Error creating file " << command[2] << std::endl;
                    continue;
                }
                for(itr = 0;itr < chain.size();itr++)
                {
                    fat->readCluster(chain[itr]);
                    for(itr2 = 0;itr2 < fi.secsperclu;itr2++)
                    {
                        fat->writeToFile(itr2,hi.blocksize,hfile);
                    }
                }
                close(hfile);
                chain.clear();
                chain.push_back(cfirst);
            }
            curid = obji.id;
        } else {
            if( (curid != OBJ_UNKNOWN) && (curid < OBJ_FATDIR)) chain.push_back(cfirst);
        }
    }

    close(hfile);
}*/
