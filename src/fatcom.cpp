/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: fastcom.cpp
 *  Implementierung von dateisystem-spezifzischen Befehlen für FAT12/16/32
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizenz, siehe license.txt
 *
 ***************************************************************************************************************/

#include "include/fatcom.h"

extern hal						h;
extern fat_driver				*fat;
extern find                 	fnd;
extern filter					fltr;
extern user_interface       	ui;
extern linux_interface      	lin;
extern fat_info             	fi;
extern hal_info             	hi;
extern source_info          	si;
extern collection           	coll;

extern std::vector<std::string> recurdirs;
extern bool 					recur;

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

void fat_hexdumb(UWORD sector,UWORD marker)
{
    UWORD itr1,itr2;
    UWORD byteidx;
    std::vector<UBYTE> line;
    UWORD offset = 0;

    byteidx = 0;

    for(itr1 = 0;itr1 < 32;itr1++)
    {
        line.clear();
        std::cout << std::right << std::setfill('0') << std::setw(4) << std::dec << offset << " |";

        for(itr2 = 0;itr2 < 16;itr2++)
        {
            line.push_back(fat->getUBYTE(sector,byteidx));
            byteidx++;
            if(marker != 0xFFFF)
            {
                if(((itr1*16)+itr2) == marker)
                {
                    std::cout << COLOR_BLUE;
                    std::cout << std::setfill('0') << std::setw(2) << std::hex << (int)line[itr2] << " ";
                    std::cout << COLOR_RESET;
                } else {
                    std::cout << COLOR_GREEN;
                    if((int)line[itr2] == 0x00) std::cout << COLOR_RED;
                    if((int)line[itr2] == 0xFF) std::cout << COLOR_YELLOW;
                    std::cout << std::setfill('0') << std::setw(2) << std::hex << (int)line[itr2] << " ";
                    std::cout << COLOR_RESET;
                }
            } else {
                std::cout << COLOR_GREEN;
                if((int)line[itr2] == 0x00) std::cout << COLOR_RED;
                if((int)line[itr2] == 0xFF) std::cout << COLOR_YELLOW;
                std::cout << std::setfill('0') << std::setw(2) << std::hex << (int)line[itr2] << " ";
                std::cout << COLOR_RESET;
            }
        }
        std::cout << "| ";
        for(itr2 = 0;itr2 < 16;itr2++)
        {
            if( (line[itr2] >= 32) && (line[itr2] <= 128) )
            {
                if(((itr1*16)+itr2) == marker)
                {
                    std::cout << COLOR_BLUE;
                    std::cout << (char)line[itr2];
                    std::cout << COLOR_RESET;
                } else {
                    std::cout << (char)line[itr2];
                }
            } else {
                if(((itr1*16)+itr2) == marker)
                {
                    std::cout << COLOR_BLUE;
                    std::cout << ".";
                    std::cout << COLOR_RESET;
                } else {
                    std::cout << ".";
                }
            }
        }
        std::cout << std::endl;
        offset += 16;
    }

    std::cout << std::dec;
}

bool fat_freeram(UWORD ramsector,UWORD fend)
{
    UWORD itr;
    UBYTE first,next;

    if(fend >= (hi.blocksize - 1)) return false;
    first = fat->getUBYTE(ramsector,fend + 1);
    if(first && (first != 0xFF)) return false;

    for(itr = fend + 1;itr < hi.blocksize;itr++)
    {
        next = fat->getUBYTE(ramsector,itr);
        if(next != first) return false;
    }

    return true;
}

bool fat_freeols(UWORD nols)
{
    UWORD itr1,itr2;
    UQWORD first;

    first = fat->getUQWORD(nols,0);

    if(first && (first != 0xFFFFFFFFFFFFFFFF) ) return false;

    for(itr1 = nols;itr1 < fi.secsperclu;itr1++)
    {
        for(itr2 = 0;itr2 < (hi.blocksize/8);itr2 += 8)
        {
            if(fat->getUQWORD(itr1,itr2) != first) return false;
        }
    }

    return true;
}

void fatChain(std::vector<std::string> &command)
{
    fatdirentry_info fdi;
    bool rmode = false;
    std::string curname;
    std::string searchname;
    bool found = false;
    bool headerout = false;
    bool val;
    chain_info chi;
    UDWORD itr;
    DWORD sitr;
    UDWORD firstclu;
    UDWORD lastclu;
    UDWORD fragment;
    UQWORD ents = 0;
    std::string lfnamecaps;
    std::vector<std::string> dirstemp;

    if(command.size() > 1)
    {
        for(itr = 1;itr < command.size();itr++)
        {
            if(command[itr] == "-r") {rmode = true;}
            else {
                if(searchname.size())
                {
                    std::cout << COLOR_RED;
                    std::cout << "Invalid parameter list" << std::endl << std::endl;
                    std::cout << COLOR_RESET;
                    ui.addCommand("help chain");
                    return;
                } else {
                    searchname = command[itr];
                }
            }
        }
    }

    if(searchname.size() && !fat->validName(searchname))
    {
        std::cout << COLOR_RED;
        std::cout << "Invalid name " << searchname << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(rmode && !recur)
    {
        recur = true;
    }

    if(rmode)
    {
        recurdirs.push_back("#");
    }

    if(!rmode)
    {
        std::cout << COLOR_BLUE;
        if(recurdirs.size()) ui.prompt();
        std::cout << std::endl;
        std::cout << "  Name          Fragment    First cluster        Last cluster         Cluster(s)           State" << std::endl;
        std::cout << COLOR_RESET;
        std::cout << "------------------------------------------------------------------------------------------------" << std::endl;
    }

    while(fat->getDirEntry(fdi))
    {
        if(rmode)
        {
            if(!fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
            {
                if( (fdi.name != ".") && (fdi.name != "..") )
                {
                    dirstemp.push_back(fdi.name);
                }
            }
        }

        if( (fdi.name[0] != '?') && !fdi.lfn )
        {
            if(searchname.size())
            {
                lfnamecaps = fdi.lfname;
                fat->validName(lfnamecaps);
                if( (fdi.name != searchname) && (lfnamecaps != searchname) ) continue;
            }

            curname = fdi.name;
            if(fdi.cluster)
            {
                fat->getChain(fdi.cluster,chi);
            } else {
                chi.chain.clear();
            }
            if(chi.chain.size())
            {
                firstclu = chi.chain[0];
                lastclu = firstclu;
            } else {
                continue;
            }

            // Filter anwenden
            if(!fltr.validSize(fdi.size)) continue;
            val = false;
            for(itr = 0;itr < chi.chain.size();itr++)
            {
                if(fltr.validCluster(chi.chain[itr])) val = true;
            }
            if(!val) continue;
            if(!fltr.validDate(fdi.crtdate)) continue;
            if(!fltr.validDate(fdi.moddate)) continue;
            if(!fltr.validDate(fdi.accdate)) continue;

            found = true;

            if(rmode && !headerout)
            {
                std::cout << std::endl;
                std::cout << COLOR_BLUE;
                if(recurdirs.size()) ui.prompt();
                std::cout << std::endl;
                std::cout << "  Name          Fragment    First cluster        Last cluster         Cluster(s)           State" << std::endl;
                std::cout << COLOR_RESET;
                std::cout << "------------------------------------------------------------------------------------------------" << std::endl;
                headerout = true;
            }

            fragment = 1;
            for(itr = 0;itr < chi.chain.size();itr++)
            {
                lastclu = chi.chain[itr];
                if( (itr > 0) && ( chi.chain[itr] != (chi.chain[itr-1]+1)) )
                {
                    lastclu = chi.chain[itr-1];
                    if(fdi.dir)
                    {
                        std::cout << std::left << std::setw(2) << std::setfill(' ') << "D";
                    } else {
                        std::cout << std::left << std::setw(2) << std::setfill(' ') << "F";
                    }
                    std::cout << std::left << std::setw(14) << std::setfill(' ') << curname;
                    std::cout << std::left << std::setw(12) << fragment;
                    std::cout << std::left << std::setw(21) << std::setfill(' ') << firstclu;
                    std::cout << std::left << std::setw(21) << std::setfill(' ') << lastclu;
                    std::cout << std::left << std::setw(21) << std::setfill(' ') << (lastclu - firstclu) + 1;
                    fragment++;
                    firstclu = chi.chain[itr];
                    lastclu = firstclu;
                    std::cout << std::endl;
                }
            }

            if(fdi.dir)
            {
                std::cout << std::left << std::setw(2) << std::setfill(' ') << "D";
            } else {
                std::cout << std::left << std::setw(2) << std::setfill(' ') << "F";
            }

            std::cout << std::left << std::setw(14) << std::setfill(' ') << curname;
            std::cout << std::left << std::setw(12) << fragment;
            std::cout << std::left << std::setw(21) << std::setfill(' ') << firstclu;
            std::cout << std::left << std::setw(21) << std::setfill(' ') << lastclu;
            std::cout << std::left << std::setw(21) << std::setfill(' ') << (lastclu - firstclu) + 1;

            if(chi.state)
            {
                std::cout << COLOR_GREEN;
                std::cout << "OK";
                std::cout << COLOR_RESET;
            } else {
                std::cout << COLOR_RED;
                std::cout << "BAD";
                std::cout << COLOR_RESET;
            }

            std::cout << std::endl;

            ents++;
        }
    }

    if(!rmode && !found)
    {
        std::cout << COLOR_RED;
        std::cout << "No entries" << std::endl;
        std::cout << COLOR_RESET;
    }

    if(!rmode) std::cout << "------------------------------------------------------------------------------------------------" << std::endl;

    if(rmode)
    {
        if(dirstemp.size())
        {
            for(sitr = dirstemp.size()-1;sitr > -1;sitr--)
            {
                recurdirs.push_back(dirstemp[sitr]);
            }
        }
        command[0].insert(0,"recur");
    }

    if(!rmode) std::cout << std::endl;
}

void fatRecur(std::vector<std::string> &command)
{
    std::string dir;
    size_info sii;

    if(!recur) return;

    do{
        dir = recurdirs[recurdirs.size()-1];
        recurdirs.pop_back();
        if(dir == "#")
        {
            if(!recurdirs.size())
            {
                recur = false;
                if(coll.files)
                {

                        std::cout << COLOR_BLUE << "Files total              " << COLOR_RESET;
                        std::cout << std::left << std::setfill(' ') << std::setw(5) << coll.files;
                        if(coll.filessize)
                        {
                            ui.getSize(coll.filessize,sii);
                            std::cout << "  (";
                            ui.coutSize(sii,true);
                            std::cout << ")" << std::endl;
                        } else {std::cout << std::endl;}
                    coll.files = 0;
                }
                if(coll.efiles)
                {
                        std::cout << COLOR_BLUE << "Erased files total       " << COLOR_RESET;
                        std::cout << std::left << std::setfill(' ') << std::setw(5) << coll.efiles;
                        if(coll.efilessize)
                        {
                            ui.getSize(coll.efilessize,sii);
                            std::cout << "  (";
                            ui.coutSize(sii,true);
                            std::cout << ")" << std::endl;
                        } else {std::cout << std::endl;}
                    coll.efiles = 0;
                }
                if(coll.dirs)
                {
                        std::cout << COLOR_BLUE << "Directories total        " << COLOR_RESET;
                        std::cout << std::left << std::setfill(' ') << std::setw(5) << coll.dirs;
                        if(coll.dirssize)
                        {
                            ui.getSize(coll.dirssize,sii);
                            std::cout << "  (";
                            ui.coutSize(sii,true);
                            std::cout << ")" << std::endl;
                        } else {std::cout << std::endl;}
                    coll.dirs = 0;
                }
                if(coll.edirs)
                {
                        std::cout << COLOR_BLUE << "Erased directories total " << COLOR_RESET;
                        std::cout << std::left << std::setfill(' ') << std::setw(5) << coll.edirs;
                        if(coll.edirssize)
                        {
                            ui.getSize(coll.edirssize,sii);
                            std::cout << "  (";
                            ui.coutSize(sii,true);
                            std::cout << ")" << std::endl;
                        } else {std::cout << std::endl;}
                    coll.edirs = 0;
                }
                std::cout << std::endl;
                return;
            } else {
                fat->openPrev();
                ui.popDir();
            }
        }
    }while(dir == "#");

    if(!fat->openDir(dir))
    {
        recur = false;
        std::cout << COLOR_RED << "Invalid directory" << COLOR_RESET << std::endl;
        return;
    }
    ui.pushDir(dir);

    command[0].erase(0,5);
}

void fatDir(std::vector<std::string> &command)
{
    bool fmode = false;
    bool tmode = false;
    bool delonly = false;
    bool dironly = false;
    bool lfn = false;
    bool rmode = false;
    bool found = false;
    bool headerout = false;
    chain_info chi;
    UDWORD itr;
    DWORD sitr;
    fatdirentry_info fdi;
    size_info sii;
    std::string searchname;
    UQWORD files = 0;
    UQWORD filessize = 0;
    UQWORD dirs = 0;
    UQWORD dirssize = 0;
    UQWORD efiles = 0;
    UQWORD efilessize = 0;
    UQWORD edirs = 0;
    UQWORD edirssize = 0;
    std::vector<std::string> dirstemp;
    std::string lfnamecaps;

    // Parameterauswertung
    if(command.size() > 1)
    {
        for(itr = 1;itr < command.size();itr++)
        {
            if(command[itr] == "-r")
            {
                recur = true;
                rmode = true;
            }
            if(command[itr] == "-f")
            {
                if(tmode)
                {
                    std::cout << COLOR_RED << "Invalid parameter list (-f OR -t)" << COLOR_RESET << std::endl << std::endl;
                    ui.addCommand("help dir");
                    return;
                }

                fmode = true;
            }
            if(command[itr] == "-t")
            {
                if(fmode)
                {
                    std::cout << COLOR_RED << "Invalid parameter list (-f OR -t)" << COLOR_RESET << std::endl << std::endl;
                    ui.addCommand("help dir");
                    return;
                }

                tmode = true;
            }
            if(command[itr] == "-d")
            {
                if(delonly)
                {
                    std::cout << COLOR_RED << "Invalid parameter list (-e OR -d)" << COLOR_RESET << std::endl << std::endl;
                    ui.addCommand("help dir");
                    return;
                } else {
                    dironly = true;
                }

            }
            if(command[itr] == "-e")
            {
                if(dironly)
                {
                    std::cout << COLOR_RED << "Invalid parameter list (-e OR -d)" << COLOR_RESET << std::endl << std::endl;
                    ui.addCommand("help dir");
                    return;
                } else {
                    delonly = true;
                }
            }
            if(command[itr] == "-l")
            {
                lfn = true;
            }
            if(command[itr][0] != '-')
            {
                searchname = command[itr];
            }
        }
    }

    // Name prüfen
    if(searchname.size() && !fat->validName(searchname))
    {
        std::cout << COLOR_RED << "Invalid name " << COLOR_RESET << searchname << std::endl << std::endl;
        return;
    }

    // Bei Rekursion Orndertrenner in Rekursions-Vector schreiben
    if(rmode)
    {
        recurdirs.push_back("#");
    }

    // Ohne Rekursion Ausgabe Header
    if(!rmode)
    {
        std::cout << std::endl;
        std::cout << COLOR_BLUE << "  Name           Creation                ";

        if(tmode || fmode)
        {
            if(tmode) {std::cout << "  Modification            Access" << std::endl;}
            if(fmode) {std::cout << "  Size (Byte)        Cluster           State        OLS" << std::endl;}
        } else {
            std::cout << "Size          Readonly Hidden System Volume Archive" << std::endl;
        }
        std::cout << COLOR_RESET;
        std::cout << "---------------------------------------------------------------------------------------------------" << std::endl;
    }

    // Einträge einlesen
    while(fat->getDirEntry(fdi))
    {
        // Bei Rekursion ungelöschte Ordner sammeln
        if(rmode)
        {
            if(!fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
            {
                if( (fdi.name != ".") && (fdi.name != "..") )
                {
                    dirstemp.push_back(fdi.name);
                }
            }
        }

        // Filter anwenden
        if(fltr.isFilter())
        {
            if(!fltr.validCluster(fdi.cluster)) continue;
            if(!fltr.validSize(fdi.size)) continue;
            if(!fltr.validDate(fdi.moddate) && !fltr.validDate(fdi.crtdate) && !fltr.validDate(fdi.accdate) ) continue;
        }

        // Nach Name und Attribut gelöscht, dir ausshließen
        if(searchname.size())
        {
            lfnamecaps = fdi.lfname;
            fat->validName(lfnamecaps);
            if( (fdi.name != searchname) && (lfnamecaps != searchname) ) continue;
        }
        if(delonly && (fdi.name[0] != '?')) continue;
        if(dironly && (!fdi.dir)) continue;

        // Eintrag auswerten
        if(!fdi.lfn)
        {
            found = true;

            // Bei Rekursion Ausgabe des Headers beim ersten Eintrags-Fund
            if(rmode && !headerout)
            {
                std::cout << std::endl;
                if(recurdirs.size())
                {
                    std::cout << COLOR_BLUE;
                    ui.prompt();
                    std::cout << COLOR_RESET;
                }
                std::cout << std::endl;
                std::cout << COLOR_BLUE << "  Name           Creation                ";

                if(tmode || fmode)
                {
                    if(tmode) {std::cout << "  Modification            Access" << std::endl;}
                    if(fmode) {std::cout << "  Size (Byte)        Cluster           State        OLS" << std::endl;}
                } else {
                    std::cout << "Size          Readonly Hidden System Volume Archive" << std::endl;
                }
                std::cout << COLOR_RESET;
                std::cout << "---------------------------------------------------------------------------------------------------" << std::endl;
                headerout = true;
            }

            // LFN-Eintrag ausgeben, falls vorhanden
            if(fdi.lfname.size() && lfn)
            {
                std::cout << "L " << fdi.lfname << std::endl;
            }

            if(fdi.dir)
            {
                if( (fdi.name != ".") && (fdi.name != "..") )
                {
                    if(fdi.deleted)
                    {
                        edirs++;
                        edirssize += fdi.size;
                        std::cout << COLOR_RED;
                        if(fat->freeCluster(fdi.cluster)) std::cout << COLOR_YELLOW;
                    }
                    else {dirs++; dirssize += fdi.size;std::cout << COLOR_GREEN;}
                }
                std::cout << std::left << std::setw(2) << "D ";
            } else {
                if(fdi.deleted)
                {
                    efiles++;
                    efilessize += fdi.size;
                    std::cout << COLOR_RED;
                    if(fat->freeCluster(fdi.cluster)) std::cout << COLOR_YELLOW;
                }
                else {
                    if(!fdi.volume) {files++; filessize += fdi.size;}
                    std::cout << COLOR_GREEN;
                }
                if(fdi.volume)
                {
                    std::cout << std::left << std::setw(2) << "V ";
                } else {
                    std::cout << std::left << std::setw(2) << "F ";
                }
            }

            std::cout << std::left << std::setfill(' ') << std::setw(15) << fdi.name;

            if(fdi.volume) {std::cout << std::endl; continue;}

            std::cout << std::right << std::setfill('0') << std::setw(4) << fdi.crtdate.year << '-';
            std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.crtdate.month << '-';
            std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.crtdate.day;
            std::cout << "  ";
            std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.crttime.hour << ':';
            std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.crttime.minute << ':';
            std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.crttime.second;
            std::cout << "    ";

            if(fmode || tmode)
            {
                if(tmode)
                {
                    std::cout << "  ";
                    std::cout << std::right << std::setfill('0') << std::setw(4) << fdi.moddate.year << '-';
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.moddate.month << '-';
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.moddate.day;
                    std::cout << "  ";
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.modtime.hour << ':';
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.modtime.minute << ':';
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.modtime.second;
                    std::cout << "    ";
                    std::cout << std::right << std::setfill('0') << std::setw(4) << fdi.accdate.year << '-';
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.accdate.month << '-';
                    std::cout << std::right << std::setfill('0') << std::setw(2) << (int)fdi.accdate.day;
                }
                if(fmode && !fdi.volume)
                {
                    std::cout << "  ";
                    std::cout << std::left << std::setfill(' ') << std::setw(19) << fdi.size;
                    std::cout << std::left << std::setfill(' ') << std::setw(18) << fdi.cluster;
                    if(fdi.freeclu)
                    {
                        std::cout << std::left << std::setfill(' ') << std::setw(13) << "Free";
                    } else {
                        std::cout << std::left << std::setfill(' ') << std::setw(13) << "Allocated";
                    }
                    std::cout << std::left << std::setfill(' ') << fdi.nols;
                }
                std::cout << COLOR_RESET << std::endl;
            } else {
                ui.getSize(fdi.size,sii);
                ui.coutSize(sii,false);
                if(fdi.readonly)
                {
                    std::cout << std::left << std::setfill(' ') << std::setw(9) << "YES";
                } else {
                    std::cout << std::left << std::setfill(' ') << std::setw(9) << "NO";
                }
                if(fdi.hidden)
                {
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "YES";
                } else {
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "NO";
                }
                if(fdi.system)
                {
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "YES";
                } else {
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "NO";
                }
                if(fdi.volume)
                {
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "YES";
                } else {
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "NO";
                }
                if(fdi.arch)
                {
                    std::cout << std::left << std::setfill(' ') << std::setw(10) << "YES";
                } else {
                    std::cout << std::left << std::setfill(' ') << std::setw(10) << "NO";
                }

                std::cout << COLOR_RESET;
                std::cout << std::endl;
            }
        }
    }

    // Ohne Rekursion Fußzeile ausgeben
    if(!rmode)
    {
        if(!found) std::cout << COLOR_RED << "No entries" << COLOR_RESET << std::endl;
        std::cout << "---------------------------------------------------------------------------------------------------" << std::endl;
        if(files)
        {
            std::cout << COLOR_BLUE << "Files              " << COLOR_RESET;
            std::cout << std::left << std::setfill(' ') << std::setw(5) << files;
            if(filessize)
            {
                ui.getSize(filessize,sii);
                std::cout << "  (";
                ui.coutSize(sii,true);
                std::cout << ")" << std::endl;
            } else {std::cout << std::endl;}
        }
        if(efiles)
        {
            std::cout << COLOR_BLUE << "Erased files       " << COLOR_RESET;
            std::cout << std::left << std::setfill(' ') << std::setw(5) << efiles;
            if(efilessize)
            {
                ui.getSize(efilessize,sii);
                std::cout << "  (";
                ui.coutSize(sii,true);
                std::cout << ")" << std::endl;
            } else {std::cout << std::endl;}
        }
        if(dirs)
        {
            std::cout << COLOR_BLUE << "Directories        " << COLOR_RESET;
            std::cout << std::left << std::setfill(' ') << std::setw(5) << dirs;
            if(dirssize)
            {
                ui.getSize(dirssize,sii);
                std::cout << "  (";
                ui.coutSize(sii,true);
                std::cout << ")" << std::endl;
            } else {std::cout << std::endl;}
        }
        if(edirs)
        {
            std::cout << COLOR_BLUE << "Erased directories " << COLOR_RESET;
            std::cout << std::left << std::setfill(' ') << std::setw(5) << edirs;
            if(edirssize)
            {
                ui.getSize(edirssize,sii);
                std::cout << "  (";
                ui.coutSize(sii,true);
                std::cout << ")" << std::endl;
            } else {std::cout << std::endl;}
        }
    }

    if(rmode) {if(found) std::cout << std::endl;}
    else {std::cout << std::endl;}

    // Bei Rekursion gesammelte Ordner in Rekursions-Vector schreiben und neuen Rekurstions-Schritt triggern,
    // Anzahl und größen in coll schreiben
    if(rmode)
    {
        if(dirstemp.size())
        {
            for(sitr = dirstemp.size()-1;sitr > -1;sitr--)
            {
                recurdirs.push_back(dirstemp[sitr]);
            }
        }
        command[0].insert(0,"recur");
        coll.dirs += dirs;
        coll.dirssize += dirssize;
        coll.edirs += edirs;
        coll.edirssize += edirssize;
        coll.files += files;
        coll.filessize += filessize;
        coll.efiles += efiles;
        coll.efilessize += efilessize;
    }
}

void fatCd(std::vector<std::string> &command)
{
    UWORD idx;
    std::string dir;
    std::string dircaps;
    bool invalidpath = false;
    std::string path;

    if(command.size() < 2)
    {
        std::cout << COLOR_RED << "Specify path" << COLOR_RESET << std::endl << std::endl;
        return;
    }

    fat->saveDir();
    ui.getPrompt(path);

    idx = 0;
    if(command[1][0] == '/')
    {
        fat->openRoot();
        ui.initPrompt();
        idx = 1;
    }

    for(;idx < command[1].size();idx++)
    {
        if(command[1][idx] != '/')
        {
            dir.push_back(command[1][idx]);
        } else {
            if(dir == "..")
            {
                if(!fat->openPrev()) {invalidpath = true; break;}
                ui.popDir();
                dir.clear();
                continue;
            }
            if(dir == ".")
            {
                dir.clear();
                continue;
            }
            if(!fat->openDir(dir)) {invalidpath = true; break;}
            ui.pushDir(dir);
            dir.clear();
        }
    }

    if(dir.size() && !invalidpath)
    {
        if(dir == "..")
        {
            if(!fat->openPrev())
            {
                invalidpath = true;
            } else {
                ui.popDir();
            }
        } else {
            if(!fat->openDir(dir))
            {
                invalidpath = true;
            } else {
                ui.pushDir(dir);
            }
        }
    }

    if(invalidpath)
    {
        fat->restoreDir();
        ui.setPrompt(path);
        std::cout << COLOR_RED << "Invalid path" << COLOR_RESET << std::endl << std::endl;
    }
}

void fatCluster(std::vector<std::string> &command)
{
    UQWORD cluster = 0;
    UWORD csector;
    UQWORD sabs;
    bool exit;
    bool update;
    int key;
    //struct object_info obji;
    static UBYTE state = 0;

    if(command.size() < 2)
    {
        std::cout << COLOR_RED;
        std::cout << "Specify cluster number (2-" << (fi.nclusters+1) << ")" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    std::stringstream stream(command[1]);
    stream >> cluster;

    if( (cluster < 2) || (cluster > (fi.nclusters + 1)) )
    {
        std::cout << COLOR_RED;
        std::cout << "Invalid cluster number (2-" << (fi.nclusters+1) << ")" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    } else {
        if(!state)
        {
            fat->readCluster(cluster);
            if(fat->freeCluster(cluster))
            {
                std::cout << "Cluster " << cluster << " free ";
            } else {
                std::cout << "Cluster " << cluster << " allocated ";
            }
            std::cout << std::endl;

            /* Neue Funktion
             *
             * eo.identObject(fat->getQWORD(0,0),obji);
            if(obji.id != OBJ_UNKNOWN)
            {
                std::cout << "- ";
                eo.coutName(obji.id);
                std::cout << std::endl << std::endl;
            } else {std::cout << std::endl << std::endl;}*/

            fat->saveDir();
            fat->openRoot();
            ui.savePrompt();
            ui.initPrompt();
            fltr.saveFilter();
            fltr.resetAll();
            fltr.setCluster("=" + command[1]);
            if(!fat->freeCluster(cluster)) ui.addCommand("chain -r");
            ui.addCommand("dir -r -e -f");
            ui.addCommand(command[0] + " " + command[1]);
            state = 1;


        } else {
            std::cout << "-- " << COLOR_BLUE << "[c]" << COLOR_RESET << "Cancel " << COLOR_BLUE << "[h]" << COLOR_RESET << "HEX-Dumb --" << std::endl;

            exit = true;

            key = ui.getKey();
            switch(key) {
                case 'h': exit = false; break;
                case 'H': exit = false; break;
                default: break;
            }

            fat->readCluster(cluster);

            update = true;
            csector = 0;
            while(!exit) {
                sabs = fat->clutosec(cluster) + csector;
                if(update)
                {
                    ui.clear();
                    std::cout << COLOR_BLUE;
                    std::cout << COLOR_BLUE << "Cluster   " << COLOR_RESET << cluster << " of " << fi.nclusters << std::endl;
                    std::cout << COLOR_BLUE << "Sector    " << COLOR_RESET << csector << " (" << sabs <<" abs.)" << std::endl;
                    fat_hexdumb(csector);
                    std::cout << "-- ";
                    std::cout << COLOR_BLUE << "[c]" << COLOR_RESET << "Cancel  ";
                    std::cout << COLOR_BLUE << "[UP]" << COLOR_RESET << "Previous  ";
                    std::cout << COLOR_BLUE << "[DOWN]" << COLOR_RESET << "Next  ";
                    std::cout << COLOR_BLUE << "[LEFT]" << COLOR_RESET << "First  ";
                    std::cout << COLOR_BLUE << "[RIGHT]" << COLOR_RESET << "Last  ";
                    std::cout << "--" << std::endl << std::endl;
                }
                update = false;
                key = ui.getKey();
                switch(key) {
                    case KEY_ARROW_UP: if(csector) csector--; update = true; break;
                    case KEY_ARROW_DOWN: if(csector < (fi.secsperclu -1)) csector++; update = true; break;
                    case KEY_ARROW_LEFT: if(csector) csector = 0; update = true; break;
                    case KEY_ARROW_RIGHT: if(csector != (fi.secsperclu - 1)) csector = fi.secsperclu - 1; update = true; break;
                    case 'c': exit = true; break;
                    case 'C': exit = true; break;
                }
            }

            std::cout << std::endl;
            fat->restoreDir();
            ui.restorePrompt();
            fltr.restoreFilter();
            state = 0;
        }
    }
}

void fatMap(std::vector<std::string> &command)
{
    UDWORD cluster = 0;
    UDWORD clastalloc = 0;
    UDWORD itr1,itr2,itr3;
    UWORD lc = 0;
    UWORD itr;
    std::string searchname;
    std::string lfnamecaps;
    fatdirentry_info fdi;
    chain_info chi;
    UDWORD lines = 40;
    bool found;
    bool chain;

    if( (command.size() < 2) || (command.size() > 4) )
    {
        std::cout << "Invalid parameter list" << std::endl << std::endl;
        ui.addCommand("help map");
        return;
    }

    for(itr = 1;itr < command.size();itr++)
    {
        if( (command[itr][0] == '-') )
        {
            if(command[itr] == "-n")
            {
            	if(static_cast<std::size_t>(itr + 1) >= command.size())
                {
                    std::cout << "Invalid parameter list" << std::endl << std::endl;
                    ui.addCommand("help map");
                    return;
                }
                searchname = command[itr+1];
                break;
            }
            std::string linesstr = command[itr];
            linesstr.erase(0,1);
            std::stringstream stream(linesstr);
            stream >> lines;
            if( (lines < 1) || (lines > 1000) )
            {
                std::cout << "Invalid number of lines (1-1000)" << std::endl << std::endl;
                return;
            }
            continue;
        }

        if( (command[itr][0] >= '0') && (command[itr][0] <= '9') )
        {
            std::stringstream stream(command[itr]);
            stream >> cluster;
            if( (cluster < 2) || (cluster > (fi.nclusters + 1)) )
            {
                std::cout << "Invalid cluster number" << std::endl << std::endl;
                return;
            }
            continue;
        }
    }

    if(searchname.size() && !fat->validName(searchname))
    {
        std::cout << "Invalid name " << searchname << std::endl << std::endl;
        return;
    }

    if(searchname.size())
    {
        found = false;
        while(fat->getDirEntry(fdi))
        {
            if(!fdi.valid || fdi.lfn || fdi.volume || fdi.deleted) continue;

            if(!fltr.validCluster(fdi.cluster)) continue;
            if(!fltr.validSize(fdi.size)) continue;

            lfnamecaps = fdi.lfname;
            fat->validName(lfnamecaps);
            if( (fdi.name != searchname) && (lfnamecaps != searchname) ) continue;

            cluster = fdi.cluster;
            found = true;
        }
        if(!found)
        {
            std::cout << "File or directory not found" << std::endl << std::endl;
            return;
        }
        fat->getChain(cluster,chi);
        if(chi.state == 0x00)
        {
            std::cout << "Invalid cluster chain" << std::endl << std::endl;
            return;
        }
    }

    std::cout << std::endl;

    std::cout << "Cluster map @ cluster " << cluster << std::endl;
    std::cout << "-----------------------------------------------------------------------------------------------" << std::endl;
    std::cout << "|          1         2         3         4         5         6         7         | Cluster" << std::endl;
    std::cout << "-----------------------------------------------------------------------------------------------" << std::endl;

    for(itr1 = 0;itr1 < lines;itr1++)
    {
        std::cout << '|';
        for(itr2 = 0;itr2 < 80;itr2++)
        {
            if(!cluster)
            {
                std::cout << " ";
                continue;
            }

            if(scan)
            {
                ; // ?
            }

            chain = false;
            for(itr3 = 0;itr3 < chi.chain.size();itr3++)
            {
                if(chi.chain[itr3] == cluster) chain = true;
            }

            if(fat->freeCluster(cluster))
            {
                std::cout << ".";
            } else {
                if(fat->endCluster(cluster))
                {
                    if(chain)
                    {
                        std::cout << COLOR_BLUE;
                        std::cout << "E";
                        std::cout << COLOR_RESET;
                    } else {
                        std::cout << COLOR_YELLOW;
                        std::cout << "E";
                        std::cout << COLOR_RESET;
                    }
                } else {
                    if(fat->badCluster(cluster))
                    {
                        if(chain)
                        {
                            std::cout << COLOR_BLUE;
                            std::cout << "B";
                            std::cout << COLOR_RESET;
                        } else {
                            std::cout << COLOR_RED;
                            std::cout << "B";
                            std::cout << COLOR_RESET;
                        }
                    } else {
                        if(chain)
                        {
                            std::cout << COLOR_BLUE;
                            std::cout << "A";
                            std::cout << COLOR_RESET;
                        } else {
                            std::cout << COLOR_GREEN;
                            std::cout << "A";
                            std::cout << COLOR_RESET;
                        }

                    }
                }
                if(cluster > clastalloc) clastalloc = cluster;
            }

            cluster++;
            if(cluster > (fi.nclusters + 1)) cluster = 0;
            }
            lc += 80;
            std::cout << "| ";
            if(cluster) std::cout << (cluster - 1);
            std::cout << std::endl;
    }

    std::cout << "----------------------------------------------------------------------------------------------" << std::endl;

    std::cout << "Last allocated cluster: " << clastalloc << std::endl;
    if(scan) std::cout << "Last unformatted cluster: " << clastunf << std::endl;
    std::cout << COLOR_RED << "B Bad           " << COLOR_RESET << "0 Formatted (0x00)     F Formatted (0xFF)" << std::endl;
    std::cout << ". Free          " << COLOR_GREEN << "A Allocated            " << COLOR_YELLOW << "E Allocated (End of chain)" << COLOR_RESET << std::endl;
    if(searchname.size())
    {
        std::cout << COLOR_BLUE << "                A File                 E File (End of chain)" << COLOR_RESET << std::endl;
    }

    std::cout << std::endl;
}

void fatSlack(std::vector<std::string> &command)
{
    fatdirentry_info fdi;
    bool rmode = false;
    int key;
    std::string searchname;
    UWORD itr;
    bool update,exit;
    bool found;
    chain_info chi;
    std::string lfnamecaps;
    std::vector<std::string> dirstemp;
    WORD dirsitr;
    UWORD fsector,lsector,csector,fend;
    UQWORD sabs;

    if(command.size() > 1)
    {
        for(itr = 1;itr < command.size();itr++)
        {
            if(command[itr] == "-r") {rmode = true;}
            else {
                if(searchname.size())
                {
                    std::cout << COLOR_RED;
                    std::cout << "Invalid parameter list" << std::endl << std::endl;
                    std::cout << COLOR_RESET;
                    ui.addCommand("help slack");
                    return;
                } else {
                    searchname = command[itr];
                }
            }
        }
    }

    if(rmode && searchname.size())
    {
        std::cout << COLOR_RED;
        std::cout << "Invalid parameter list" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        ui.addCommand("help slack");
        return;
    }

    if(searchname.size() && !fat->validName(searchname))
    {
        std::cout << COLOR_RED;
        std::cout << "Invalid name " << searchname << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(rmode && !recur)
    {
        recur = true;
    }

    if(rmode)
    {
        std::cout << std::endl;
        if(recurdirs.size())
        {
            std::cout << COLOR_BLUE;
            ui.prompt();
            std::cout << COLOR_RESET;
        }
        recurdirs.push_back("#");
    }

    if(searchname.size())
    {
        found = false;
        while(fat->getDirEntry(fdi))
        {
            if(rmode)
            {
                if(!fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
                {
                    if( (fdi.name != ".") && (fdi.name != "..") )
                    {
                        dirstemp.push_back(fdi.name);
                    }
                }
            }

            if(!fdi.dir && !fdi.lfn && (fdi.name[0] != '?') )
            {
                found = true;

                if(fdi.size / hi.blocksize)
                {
                    fend = (fdi.size % hi.blocksize) - 1;
                } else {
                    fend = hi.blocksize - 1;
                }

                lfnamecaps = fdi.lfname;
                fat->validName(lfnamecaps);
                if( (fdi.name != searchname) && (lfnamecaps != searchname) ) continue;
                if(fdi.volume) continue;

                fat->getChain(fdi.cluster,chi);
                if(!fdi.nols)
                {
                    std::cout << COLOR_RED;
                    std::cout << "No overlapping sectors in cluster " << chi.chain[chi.chain.size()-1] << std::endl;
                    std::cout << COLOR_RESET;
                    continue;
                }

                fat->readCluster(chi.chain[chi.chain.size()-1]);
                update = true;
                fsector = fi.secsperclu - fdi.nols - 1;
                csector = fsector;
                lsector = fi.secsperclu - 1;
                exit = false;
                while(!exit) {
                    sabs = fat->clutosec(chi.chain[chi.chain.size()-1]);
                    if(update)
                    {
                        ui.clear();
                        std::cout << COLOR_BLUE;
                        std::cout << COLOR_BLUE << "Cluster   " << COLOR_RESET << (chi.chain.size() - 1) << " of " << fi.nclusters << std::endl;
                        std::cout << COLOR_BLUE << "Sector    " << COLOR_RESET << csector << " (" << sabs <<" abs.)" << std::endl;
                        if(csector == fsector)
                        {
                            std::cout << COLOR_BLUE << "RAM-Slack" << COLOR_RESET << std::endl;
                            fat_hexdumb(csector,fend);
                            std::cout << COLOR_BLUE << "File end @ offset " << fend << std::endl;
                        } else {
                            std::cout << COLOR_BLUE << "Drive-Slack" << COLOR_RESET << std::endl;
                            fat_hexdumb(csector);
                        }
                        std::cout << "-- ";
                        std::cout << COLOR_BLUE << "[c]" << COLOR_RESET << "Cancel  ";
                        std::cout << COLOR_BLUE << "[UP]" << COLOR_RESET << "Previous  ";
                        std::cout << COLOR_BLUE << "[DOWN]" << COLOR_RESET << "Next  ";
                        std::cout << COLOR_BLUE << "[LEFT]" << COLOR_RESET << "First  ";
                        std::cout << COLOR_BLUE << "[RIGHT]" << COLOR_RESET << "Last  ";
                        std::cout << "--" << std::endl << std::endl;
                    }
                    update = false;
                    key = ui.getKey();
                    switch(key) {
                        case KEY_ARROW_UP: if(csector != fsector) csector--; update = true; break;
                        case KEY_ARROW_DOWN: if(csector != lsector) csector++; update = true; break;
                        case KEY_ARROW_LEFT: if(csector != fsector) csector = fsector; update = true; break;
                        case KEY_ARROW_RIGHT: if(csector != lsector) csector = lsector; update = true; break;
                        case 'c': exit = true; break;
                        case 'C': exit = true; break;
                    }
                }
            }
        }
        if(!found)
        {
            std::cout << "File " << searchname << " not found" << std::endl;
        }

    } else {
        std::cout << std::endl;
        std::cout << COLOR_BLUE;
        std::cout << "Name           RAM   DRIVE  OLS" << std::endl;
        std::cout << COLOR_RESET;
        std::cout << "----------------------------------" << std::endl;
        found = false;
        while(fat->getDirEntry(fdi))
        {
            if(rmode)
            {
                if(!fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
                {
                    if( (fdi.name != ".") && (fdi.name != "..") )
                    {
                        dirstemp.push_back(fdi.name);
                    }
                }
            }

            if(!fdi.volume && !fdi.dir && !fdi.lfn && (fdi.name[0] != '?'))
            {
                found = true;
                if(fdi.size / hi.blocksize)
                {
                    fend = (fdi.size % hi.blocksize) - 1;
                } else {
                    fend = hi.blocksize - 1;
                }
                std::cout << std::left << std::setw(15) << std::setfill(' ') << fdi.name;
                fat->getChain(fdi.cluster,chi);
                fat->readCluster(chi.chain[chi.chain.size()-1]);
                if(fat_freeram((fi.secsperclu - fdi.nols - 1),fend))
                {
                    std::cout << COLOR_RED;
                    std::cout << std::left << std::setfill(' ') << std::setw(6) << "Empty";
                    std::cout << COLOR_RESET;
                } else {
                    std::cout << COLOR_GREEN;
                    std::cout << std::left << std::setfill(' ') << std::setw(6) << "Data";
                    std::cout << COLOR_RESET;
                }
                if(fat_freeols(fi.secsperclu - fdi.nols))
                {
                    std::cout << COLOR_RED;
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "Empty";
                    std::cout << COLOR_RESET;
                } else {
                    std::cout << COLOR_GREEN;
                    std::cout << std::left << std::setfill(' ') << std::setw(7) << "Data";
                    std::cout << COLOR_RESET;
                }
                std::cout << fdi.nols << std::endl;
            }
        }
        if(!found)
        {
            std::cout << COLOR_RED;
            std::cout << "No entries found" << std::endl;
            std::cout << COLOR_RESET;
        }
        std::cout << "----------------------------------" << std::endl;
    }

    if(rmode)
    {
        if(dirstemp.size())
        {
            for(dirsitr = dirstemp.size()-1;dirsitr > -1;dirsitr--)
            {
                recurdirs.push_back(dirstemp[dirsitr]);
            }
        }
        command[0].insert(0,"recur");
    }

    std::cout << std::endl;
}

void fatExtract(std::vector<std::string> &command)
{
    int hfile = -1;
    std::string lfnamecaps;
    std::string searchname;
    std::string filename;
    std::string slackfile;
    std::string pathext;
    std::string path;
    std::vector<std::string> dirstemp;
    fatdirentry_info fdi;
    chain_info chi;
    bool slackonly = false;
    bool slacktoo = false;
    bool found = false;
    bool rmode = false;
    UDWORD blc;
    UWORD slc;
    UWORD bls;
    UDWORD itr1;
    DWORD sitr,itr2;


    if(command.size() > 1)
    {
        for(itr1 = 1;itr1 < command.size();itr1++)
        {
            if(command[itr1] == "-s") {slackonly = true; continue;}
            if(command[itr1] == "-a") {slacktoo = true; continue;}
            if(command[itr1] == "-r") {rmode = true; recur = true; continue;}
            searchname = command[itr1];
        }
    }

    if(searchname.size() && !fat->validName(searchname))
    {
        std::cout << COLOR_RED;
        std::cout << "Invalid name " << searchname << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    if(rmode)
    {
        recurdirs.push_back("#");
        std::cout << COLOR_BLUE;
        ui.prompt();
        std::cout << COLOR_RESET;
        std::cout << std::endl;
    }

    lin.getPathExt(pathext);
    ui.getPrompt(path);
    path.pop_back();
    path.push_back('/');

    if(!lin.createSubDirs(path,PATH_EXTRACT))
    {
        std::cout << COLOR_RED;
        std::cout << "Error creating path" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        return;
    }

    path = pathext + path;

    while(fat->getDirEntry(fdi))
    {
        if(rmode)
        {
            if(!fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
            {
                if( (fdi.name != ".") && (fdi.name != "..") )
                {
                    dirstemp.push_back(fdi.name);
                }
            }
        }

        if(!fdi.volume && !fdi.dir && !fdi.lfn && (fdi.name[0] != '?') )
        {
            if(searchname.size())
            {
                lfnamecaps = fdi.lfname;
                fat->validName(lfnamecaps);
                if( (fdi.name != searchname) && (lfnamecaps != searchname) ) continue;
            }

            filename = path;
            slackfile = filename;
            if(fdi.lfname.size())
            {
                filename += fdi.lfname;
                slackfile += fdi.lfname;
            } else {
                filename += fdi.name;
                slackfile += fdi.name;
            }
            for(itr1 = 0;itr1 < slackfile.size();itr1++)
            {
                if(slackfile[itr1] == '.') slackfile[itr1] = '_';
            }
            slackfile += ".SLK";

            found = true;

            blc = fdi.size % (fi.secsperclu * hi.blocksize);
            slc = blc / hi.blocksize;
            bls = blc % hi.blocksize;
            if(!bls) slc--;

            fat->getChain(fdi.cluster,chi);

            // File
            if(!slackonly)
            {
                std::cout << "Extracting " << filename << " . . . ";
                if(!chi.state)
                {
                    std::cout << COLOR_RED << "ERROR" << COLOR_RESET << std::endl;
                    std::cout << "-> Bad cluster chain" << std::endl;
                    continue;
                }

                hfile = open(filename.c_str(),O_CREAT | O_WRONLY,0777);
                if(hfile == -1)
                {
                    std::cout << COLOR_RED << "ERROR" << COLOR_RESET << std::endl;
                    std::cout << "-> Creating file" << std::endl;
                    continue;
                }

                for(itr1 = 0;itr1 < chi.chain.size();itr1++)
                {
                    fat->readCluster(chi.chain[itr1]);
                    if(blc)
                    {
                        if(itr1 == (chi.chain.size()-1))
                        {
                            for(itr2 = 0;itr2 < slc;itr2++)
                            {
                                if( (itr2 == (slc-1)) && bls)
                                {
                                    fat->writeToFile(itr2,bls,hfile);
                                } else {
                                    fat->writeToFile(itr2,hi.blocksize,hfile);
                                }
                            }
                        } else {
                            for(itr2 = 0;itr2 < fi.secsperclu;itr2++) fat->writeToFile(itr2,hi.blocksize,hfile);
                        }
                    } else {
                        for(itr2 = 0;itr2 < fi.secsperclu;itr2++) fat->writeToFile(itr2,hi.blocksize,hfile);
                    }
                }
                close(hfile);
                std::cout << COLOR_GREEN << "OK" << COLOR_RESET << std::endl;
            }

            // Slack
            if(slackonly || slacktoo)
            {
                if(!fdi.nols) continue;

                std::cout << "Extracting " << slackfile << " . . . ";
                if(!chi.state)
                {
                    std::cout << COLOR_RED << "ERROR" << COLOR_RESET << std::endl;
                    std::cout << "-> Bad cluster chain" << std::endl;
                    continue;
                }

                hfile = open(slackfile.c_str(),O_CREAT | O_WRONLY,0777);
                if(hfile == -1)
                {
                    std::cout << COLOR_RED << "ERROR" << COLOR_RESET << std::endl;
                    std::cout << "-> Creating file" << std::endl;
                    continue;
                }
                fat->readCluster(chi.chain[chi.chain.size()-1]);
                for(itr1 = slc;itr1 < fi.secsperclu;itr1++) fat->writeToFile(itr1,hi.blocksize,hfile);
                close(hfile);
                std::cout << COLOR_GREEN << "OK" << COLOR_RESET << std::endl;
            }

        }
    }

    if(rmode)
    {
        if(dirstemp.size())
        {
            for(sitr = dirstemp.size()-1;sitr > -1;sitr--)
            {
                recurdirs.push_back(dirstemp[sitr]);
            }
        }
        command[0].insert(0,"recur");
    }

    if(!found)
    {
        std::cout << COLOR_RED;
        std::cout << "No entries found" << std::endl;
        std::cout << COLOR_RESET;
    }

    std::cout << std::endl;
}

void fatRecover(std::vector<std::string> &command)
{
    int hfile = -1;
    DWORD sitr;
    std::string searchname;
    std::string filename;
    std::string pathrec;
    std::string path;
    fatdirentry_info fdi;
    chain_info chi;
    bool found = false;
    bool rmode = false;
    bool amode;
    std::vector<std::string> dirstemp;

    UDWORD calcclusters;
    UDWORD curcluster;
    UDWORD firstcluster;
    UDWORD lastcluster;

    UDWORD blc;
    UWORD slc;
    UWORD bls;
    UDWORD itr1;
    DWORD itr2;

    if(command.size() > 1)
    {
        if(command[1] == "-r")
        {
            rmode = true;
            recur = true;
            if(command.size() > 2) searchname = command[2];
        } else {
            searchname = command[1];
        }
    }

    if(searchname.size() && !fat->validName(searchname))
    {
        std::cout << "Invalid name " << searchname << std::endl << std::endl;
        return;
    }

    if(rmode)
    {
        std::cout << COLOR_BLUE;
        ui.prompt();
        std::cout << COLOR_RESET;
        std::cout << std::endl;
    }

    while(fat->getDirEntry(fdi))
    {
        if(rmode)
        {
            if(!fdi.volume && !fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
            {
                if( (fdi.name != ".") && (fdi.name != "..") )
                {
                    dirstemp.push_back(fdi.name);
                }
            }
        }

        if(!fdi.volume && !fdi.dir && !fdi.lfn && (fdi.name[0] == '?') )
        {
            if(searchname.size() && (fdi.name != searchname)) continue;

            lin.getPathRec(pathrec);
            ui.getPrompt(path);
            path.pop_back();
            path.push_back('/');

            if(!lin.createSubDirs(path,PATH_RECOVER))
            {
                std::cout << COLOR_RED;
                std::cout << "Error creating path" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                return;
            }

            path = pathrec + path;

            filename = path;
            fdi.name[0] = 'Q';
            filename += fdi.name;

            found = true;

            blc = fdi.size % (fi.secsperclu * hi.blocksize);
            slc = blc / hi.blocksize;
            bls = blc % hi.blocksize;
            if(bls) slc++;

            std::cout << "Recovering " << filename << " . . . ";

            if(!fdi.size)
            {
                std::cout << COLOR_RED;
                std::cout << "ERROR" << std::endl;
                std::cout << COLOR_RESET;
                std::cout << "-> Nothing to recover" << std::endl;
                continue;
            }

            calcclusters = fdi.size / (hi.blocksize * fi.secsperclu);
            if((fdi.size % (hi.blocksize * fi.secsperclu))) calcclusters++;

            curcluster = fdi.cluster;

            if(!fat->freeCluster(curcluster))
            {
                std::cout << COLOR_RED;
                std::cout << "ERROR" << std::endl;
                std::cout << COLOR_RESET;
                std::cout << "-> Cluster " << curcluster << " allocated" << std::endl;
                continue;
            }

            hfile = open(filename.c_str(),O_CREAT | O_WRONLY,0777);
            if(hfile == -1)
            {
                std::cout << COLOR_RED;
                std::cout << "ERROR" << std::endl;
                std::cout << COLOR_RESET;
                std::cout << "-> Opening file" << std::endl;
                continue;
            }

            std::cout << COLOR_GREEN;
            std::cout << "OK" << std::endl;
            std::cout << COLOR_RESET;

            firstcluster = curcluster;
            amode = false;

            for(itr1 = 0;itr1 < calcclusters;)
            {
                if(curcluster > (fi.nclusters+1)) break;

                if(!fat->freeCluster(curcluster))
                {
                    if(!amode)
                    {
                        lastcluster = curcluster - 1;
                        std::cout << "Clusters " << firstcluster << " - " << lastcluster << std::endl;
                        amode = true;
                    }
                    curcluster++;
                    continue;
                }

                if(amode)
                {
                    amode = false;
                    firstcluster = curcluster;
                }

                fat->readCluster(curcluster);

                if(blc && (itr1 == (calcclusters - 1)))
                {
                    for(itr2 = 0;itr2 < slc;itr2++)
                    {
                        if( (itr2 == (slc-1)) && bls)
                        {
                            fat->writeToFile(itr2,bls,hfile);
                        } else {
                            fat->writeToFile(itr2,hi.blocksize,hfile);
                        }
                    }
                } else {
                    for(itr2 = 0;itr2 < fi.secsperclu;itr2++)
                    {
                        fat->writeToFile(itr2,hi.blocksize,hfile);
                    }
                }

                itr1++;
                curcluster++;
            }

            std::cout << "Clusters " << firstcluster << " - " << (curcluster-1) << std::endl;

            close(hfile);
        }
    }

    if(rmode)
    {
        if(dirstemp.size())
        {
            for(sitr = dirstemp.size()-1;sitr > -1;sitr--)
            {
                recurdirs.push_back(dirstemp[sitr]);
            }
        }
        command[0].insert(0,"recur");
    }

    if(!found)
    {
        std::cout << COLOR_RED;
        std::cout << "No entries found" << std::endl;
        std::cout << COLOR_RESET;
    }

    std::cout << std::endl;
}

void fatEScan(std::vector<std::string> &command)
{
    UDWORD pictures = 0;
    UDWORD videos = 0;
    UDWORD sounds = 0;
    UDWORD office = 0;
    UDWORD archives = 0;
    UDWORD others = 0;
    UDWORD filesystems = 0;
    UDWORD vdirs = 0;
    UQWORD itr;
    std::string path;
    std::ofstream fout;
    std::streambuf* foutBuf;

    std::cout << "Find erased files and file system objects" << std::endl << std::endl;
    std::cout << "Scanning clusters . . . " << std::endl;

    lin.getPathMain(path);
    path += command[2];
    fout.open(path);
    foutBuf = std::cout.rdbuf();
    std::cout.rdbuf(fout.rdbuf());

    std::cout << std::left << std::setfill(' ') << std::setw(21) << "Cluster";
    std::cout << "Description" << std::endl;
    std::cout << "-----------------------------------------------------------" << std::endl;

    for(itr = 2;itr <= 10000;itr++)
    {
        if(!fat->freeCluster(itr)) continue;
        fat->readCluster(itr);

        if(fat->dirCluster())
        {
            if(fat->addVDir())
            {
                vdirs++;
                std::cout << std::left << std::setfill(' ') << std::setw(21) << itr;
                std::cout << "Virtual directory" << std::endl;
                continue;
            }
        }

        /*
         * Noch in Planung
         *
        eo.identObject(fat->getUQWORD(0,0),obji);
        if(obji.id != OBJ_UNKNOWN)
        {
            std::cout << std::left << std::setfill(' ') << std::setw(21) << itr;
            eo.coutName(obji.id);
            std::cout << std::endl;
            switch(obji.group)
            {
                case GROUP_PICTURES:
                {
                    pictures++;
                    break;
                }
                case GROUP_VIDEOS:
                {
                    videos++;
                    break;
                }
                case GROUP_SOUNDS:
                {
                    sounds++;
                    break;
                }
                case GROUP_OFFICE:
                {
                    office++;
                    break;
                }
                case GROUP_ARCHIVES:
                {
                    archives++;
                    break;
                }
                case GROUP_OTHERS:
                {
                    others++;
                    break;
                }
                case GROUP_FS:
                {
                    filesystems++;
                    break;
                }
            }

        }*/
    }

    std::cout.rdbuf(foutBuf);

    std::cout << std::endl;
    std::cout << "Summary" << std::endl;
    std::cout << "---------------------------------------------------" << std::endl;
    if(pictures)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Pictures              : " << pictures << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "Pictures              : " << pictures << std::endl;
        std::cout << COLOR_RESET;
    }
    if(videos)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Videos                : " << videos << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "Videos                : " << videos << std::endl;
        std::cout << COLOR_RESET;
    }
    if(sounds)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Sounds                : " << sounds << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "Sounds                : " << sounds << std::endl;
        std::cout << COLOR_RESET;
    }
    if(office)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Office                : " << office << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "Office                : " << office << std::endl;
        std::cout << COLOR_RESET;
    }
    if(archives)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Archives              : " << archives << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "Archives              : " << archives << std::endl;
        std::cout << COLOR_RESET;
    }
    if(others)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Others                : " << others << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "Others                : " << others << std::endl;
        std::cout << COLOR_RESET;
    }
    if(filesystems)
    {
        std::cout << COLOR_GREEN;
        std::cout << "File system objects   : " << filesystems << std::endl;
        std::cout << COLOR_RESET;
    } else {
        std::cout << COLOR_RED;
        std::cout << "File system objects   : " << filesystems << std::endl;
        std::cout << COLOR_RESET;
    }
    if(vdirs)
    {
        std::cout << COLOR_GREEN;
        std::cout << "Virtual directories   : " << vdirs << std::endl << std::endl;
        std::cout << COLOR_RESET;

    } else {
        std::cout << COLOR_RED;
        std::cout << "Virtal directories    : " << vdirs << std::endl;
        std::cout << COLOR_RESET;
    }
}

void fatScan(std::vector<std::string> &command)
{
    UQWORD idx1,idx2,idx3;
    UQWORD cfirst = 1;
    UQWORD clast = 0;
    UBYTE findmode;
    bool found;
    bool range;
    bool amode = false;
    bool fmode = false;

    findmode = fnd.getMode();

    if( (command.size() < 2) || (command.size() > 3) )
    {
        std::cout << COLOR_RED;
        std::cout << "Invalid parameter list" << std::endl << std::endl;
        std::cout << COLOR_RESET;
        ui.addCommand("help scan");
        return;
    }

    if( (command.size() == 3) && (command[1] == "-e")) {fatEScan(command); return;}

    for(idx1 = 1;idx1 < command.size();idx1++)
    {
        if(command[idx1] == "-a")
        {
            if(fmode)
            {
                std::cout << COLOR_RED;
                std::cout << "Invalid parameter list" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                ui.addCommand("help scan");
                return;
            }
            amode = true;
        }
        if(command[idx1] == "-f")
        {
            if(amode)
            {
                std::cout << COLOR_RED;
                std::cout << "Invalid parameter list" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                ui.addCommand("help scan");
                return;
            }
            fmode = true;
        }
        range = false;
        std::string commandtemp = command[idx1];
        for(idx2 = 0;idx2 < commandtemp.size();idx2++)
        {
            if(commandtemp[idx2] == '-') range = true;
        }
        if(range)
        {
            if(!ui.strtoint(commandtemp,cfirst,clast))
            {
                std::cout << COLOR_RED;
                std::cout << "Invalid parameter list" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                ui.addCommand("help scan");
                return;
            }
            if(clast < cfirst)
            {
                std::cout << COLOR_RED;
                std::cout << "Invalid cluster range" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                ui.addCommand("help scan");
                return;
            }
        } else {
            if(!ui.strtoint(commandtemp,cfirst))
            {
                std::cout << COLOR_RED;
                std::cout << "Invalid parameter list" << std::endl << std::endl;
                std::cout << COLOR_RESET;
                ui.addCommand("help scan");
            }
            clast = cfirst;
        }
    }

    std::cout << "Find ";

    switch(findmode)
    {
        case FND_DATA:
        {
            std::cout << "data clusters" << std::endl << std::endl;
            break;
        }
        case FND_EMPTY:
        {
            std::cout << "empty clusters" << std::endl << std::endl;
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
        case FND_ASCII:
        {
            std::cout << "ASCII-String ";
            std::cout << '"';
            fnd.coutValue();
            std::cout << '"';
            std::cout << std::endl << std::endl;
            break;
        }
        case FND_UNILEF:
        {
            std::cout << "UTC16-String (LEF) ";
            std::cout << '"';
            fnd.coutValue();
            std::cout << '"';
            std::cout << std::endl << std::endl;
            break;
        }
        case FND_UNIBEF:
        {
            std::cout << "UTC16-String (BEF) ";
            std::cout << '"';
            fnd.coutValue();
            std::cout << '"';
            std::cout << std::endl << std::endl;
            break;
        }
    }

    fnd.reset();

    found = false;

    std::cout << "Scanning clusters . . ." << std::endl << std::endl;

    for(idx1 = cfirst;idx1 <= clast;idx1++)
    {
        if(amode && fat->freeCluster(idx1)) continue;
        if(fmode && !fat->freeCluster(idx1)) continue;

        fat->readCluster(idx1);

        switch(findmode)
        {
            case FND_DATA:
            {
                //if(!fat->emptyCluster()) update = true;
                break;
            }
            case FND_EMPTY:
            {
                //if(fat->emptyCluster()) update = true;
                break;
            }
            case FND_HEX:
            case FND_ASCII:
            case FND_UNILEF:
            case FND_UNIBEF:
            {
                for(idx2 = 0;idx2 < fi.secsperclu;idx2++)
                {
                    for(idx3 = 0;idx3 < hi.blocksize;idx3++)
                    {
                        if(fnd.check(fat->getUBYTE(idx2,idx3)))
                        {
                            std::cout << COLOR_BLUE;
                            std::cout << "Match @ cluster " << idx1 << " (Sector " << idx2 << ")" << std::endl;
                            std::cout << COLOR_RESET;
                            fat_hexdumb(idx2,idx3);
                            std::cout << COLOR_BLUE;
                            std::cout << "Offset " << idx3 << std::endl;
                            std::cout << COLOR_RESET;
                            if(!ui.waitForKey()) {idx1 = clast + 1; break;}
                            found = true;
                            std::cout << std::endl << "Scanning clusters . . ." << std::endl << std::endl;
                        }
                    }
                }
            }
            break;
        }
    }

    if(!found) {
        std::cout << COLOR_RED << "No matches" << COLOR_RESET << std::endl << std::endl;
    } else {
        std::cout << "Scanning clusters . . . ";
        std::cout << COLOR_GREEN << "done" << COLOR_RESET;
        std::cout << std::endl << std::endl;
    }
}

void fatSnap(std::vector<std::string> &command)
{
    bool rmode = true;
    fatdirentry_info fdi;
    size_info sii;
    WORD itr;
    UQWORD files = 0;
    UQWORD filessize = 0;
    UQWORD dirs = 0;
    UQWORD dirssize = 0;
    UQWORD efiles = 0;
    UQWORD efilessize = 0;
    UQWORD edirs = 0;
    UQWORD edirssize = 0;
    std::vector<std::string> dirstemp;

    if(command.size() > 1)
    {
        ui.addCommand("help snap");
        return;
    }

    if(rmode)
    {
        recurdirs.push_back("#");
        if(!recur) recur = true;
        std::cout << std::endl;
    }

    std::cout << COLOR_BLUE;
    ui.prompt();
    std::cout << COLOR_RESET;
    std::cout << std::endl;

    while(fat->getDirEntry(fdi))
    {
        if(rmode)
        {
            if(!fdi.lfn && fdi.dir && (fdi.name[0] != '?'))
            {
                if( (fdi.name != ".") && (fdi.name != "..") )
                {
                    dirstemp.push_back(fdi.name);
                }
            }
        }

        if( (fdi.name == ".") || (fdi.name == "..") ) continue;
        if(fdi.volume) continue;

        if(!fdi.lfn)
        {
            if(fdi.deleted)
            {
                if(fdi.dir) {edirs++; edirssize += fdi.size;}
                else {efiles++; efilessize += fdi.size;}
            } else {
                if(fdi.dir) {dirs++; dirssize += fdi.size;}
                else {files++; filessize += fdi.size;}
            }
        }
    }

    std::cout << "Files              ";
    std::cout << std::left << std::setfill(' ') << std::setw(5) << files;
    if(filessize)
    {
        ui.getSize(filessize,sii);
        std::cout << "  (";
        ui.coutSize(sii,true);
        std::cout << ")" << std::endl;
    } else {std::cout << std::endl;}
    std::cout << "Erased files       ";
    std::cout << std::left << std::setfill(' ') << std::setw(5) << efiles;
    if(efilessize)
    {
        ui.getSize(efilessize,sii);
        std::cout << "  (";
        ui.coutSize(sii,true);
        std::cout << ")" << std::endl;
    } else {std::cout << std::endl;}
    std::cout << "Directories        ";
    std::cout << std::left << std::setfill(' ') << std::setw(5) << dirs;
    if(dirssize)
    {
        ui.getSize(dirssize,sii);
        std::cout << "  (";
        ui.coutSize(sii,true);
        std::cout << ")" << std::endl;
    } else {std::cout << std::endl;}
    std::cout << "Erased directories ";
    std::cout << std::left << std::setfill(' ') << std::setw(5) << edirs;
    if(edirssize)
    {
        ui.getSize(edirssize,sii);
        std::cout << "  (";
        ui.coutSize(sii,true);
        std::cout << ")" << std::endl;
    } else {std::cout << std::endl;}

    if(rmode)
    {
        if(dirstemp.size())
        {
            for(itr = dirstemp.size()-1;itr > -1;itr--)
            {
                recurdirs.push_back(dirstemp[itr]);
            }
        }
        command[0].insert(0,"recur");
    }
}
