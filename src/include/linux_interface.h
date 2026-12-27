#ifndef LINUX_INTERFACE_H
#define LINUX_INTERFACE_H

#include "forex.h"

#define         LINERR_PATHMAIN         0x0001
#define         LINERR_PATHEXT          0x0002
#define         LINERR_PATHREC          0x0003
#define         LINERR_PATHCREATE       0x0004

#define         PATH_EXTRACT            0x00
#define         PATH_RECOVER            0x01

class linux_interface
{
    private:
                std::string             _pathmain;
                std::string             _pathext;
                std::string             _pathrec;

    public:
                                        linux_interface(void);
                UWORD                   init(void);
                bool                    setPathMain(std::string &path);
                void                    getPathMain(std::string &path);
                void                    getPathExt(std::string &path);
                void                    getPathRec(std::string &path);
                bool                    createSubDirs(std::string path,UBYTE pathid);
};

#endif
