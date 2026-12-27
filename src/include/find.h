#ifndef FIND_H
#define FIND_H

#include "forex.h"

#define     FND_DATA                0x00
#define     FND_EMPTY               0x01
#define     FND_HEX                 0x02
#define     FND_ASCII               0x03
#define     FND_UNILEF              0x04
#define     FND_UNIBEF              0x05

class find
{
    private:
            UBYTE                   _mode;
            UBYTE                   _index;
            std::vector<UBYTE>      _data;
    public:
                                    find(void);
            UBYTE                   getMode(void);
            void                    coutValue(void);
            bool                    setMode(UBYTE mode,std::string &para);
            void                    reset(void);
            bool                    check(UBYTE b);
};

#endif
