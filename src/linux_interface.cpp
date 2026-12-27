#include "include/linux_interface.h"

linux_interface::linux_interface(void)
{
    _pathmain = "/usr/local/share/forex/";
    _pathext = _pathmain + "extract/";
    _pathrec = _pathmain + "recover/";
}

UWORD linux_interface::init(void)
{
    DIR *dir = NULL;

    dir = opendir(_pathmain.c_str());
    if(dir == NULL) return LINERR_PATHMAIN;
    closedir(dir);
    dir = NULL;
    dir = opendir(_pathext.c_str());
    if(dir == NULL) return LINERR_PATHEXT;
    closedir(dir);
    dir = NULL;
    dir = opendir(_pathrec.c_str());
    if(dir == NULL) return LINERR_PATHREC;
    closedir(dir);

    return ERR_OK;
}

bool linux_interface::setPathMain(std::string &path)
{
    DIR *dir = NULL;
    std::string path_ext;
    std::string path_rec;

    dir = opendir(path.c_str());
    if(dir == NULL)
    {
        if(mkdir(path.c_str(),0777) == -1)
        {
            return LINERR_PATHCREATE;
        }
    }

    closedir(dir);
    dir = NULL;
    path_ext = path + "extract/";

    dir = opendir(path_ext.c_str());
    if(dir == NULL)
    {
        if(mkdir(path_ext.c_str(),0777) == -1)
        {
            return LINERR_PATHCREATE;
        }
    }

    closedir(dir);
    dir = NULL;
    path_rec = path + "recover/";

    dir = opendir(path_rec.c_str());
    if(dir == NULL)
    {
        if(mkdir(path_rec.c_str(),0777) == -1)
        {
            return LINERR_PATHCREATE;
        }
    }

    closedir(dir);

    _pathmain = path;
    _pathrec = path_rec;
    _pathext = path_ext;

    return true;
}

void linux_interface::getPathMain(std::string &path)
{
    path = _pathmain;
}

void linux_interface::getPathExt(std::string &path)
{
    path = _pathext;
}

void linux_interface::getPathRec(std::string &path)
{
    path = _pathrec;
}

bool linux_interface::createSubDirs(std::string path,UBYTE pathid)
{
    UWORD itr;
    std::string current;
    DIR *dir;

    switch(pathid)
    {
        case PATH_EXTRACT: path = _pathext + path; itr = _pathext.size(); break;
        case PATH_RECOVER: path = _pathrec + path; itr = _pathrec.size(); break;
        default: return false;
    }

    for(;itr < path.size();itr++)
    {
        if(path[itr] == '/')
        {
            current = path.substr(0,itr);
            dir = NULL;
            dir = opendir(current.c_str());
            if(dir == NULL)
            {
                if(mkdir(current.c_str(),0777) == -1)
                {
                    return false;
                }
            }
        }
    }

    return true;
}
