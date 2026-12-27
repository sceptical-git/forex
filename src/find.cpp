#include "include/find.h"

find::find(void)
{
    _mode = FND_DATA;
    _index = 0;
}

UBYTE find::getMode(void)
{
    return _mode;
}

bool find::setMode(UBYTE mode,std::string &para)
{
    std::vector<UBYTE> data;
    UWORD itr;
    char c1,c2;

    switch(mode)
    {
        case FND_DATA:
        {
            _mode = FND_DATA;
            _index = 0;
            break;
        }
        case FND_EMPTY:
        {
            _mode = FND_EMPTY;
            _index = 0;
            break;
        }
        case FND_HEX:
        {
            if(para.size()%2) return false;
            for(itr = 0;itr < para.size();itr+=2)
            {
                c1 = para[itr];
                if( ((c1 < '0') || (c1 > '9')) && ((c1 < 'a') || (c1 > 'f')) ) return false;
                c2 = para[itr+1];
                if( ((c2 < '0') || (c2 > '9')) && ((c2 < 'a') || (c2 > 'f')) ) return false;
                if( (c1 >= '0') && (c1 <= '9') ) c1 = (int)c1 - (int)'0';
                if( (c1 >= 'a') && (c1 <= 'f') ) c1 = (int)c1 - (int)'a' + 10;
                if( (c2 >= '0') && (c2 <= '9') ) c2 = (int)c2 - (int)'0';
                if( (c2 >= 'a') && (c2 <= 'f') ) c2 = (int)c2 - (int)'a' + 10;
                data.push_back(((int)c1*16)+(int)c2);
            }
            _mode = FND_HEX;
            _index = 0;
            _data = data;
            break;
        }
        case FND_ASCII:
        {
            for(itr = 0;itr < para.size();itr++) data.push_back((UBYTE)para[itr]);
            _mode = FND_ASCII;
            _index = 0;
            _data = data;
            break;
        }
        case FND_UNILEF:
        {
            for(itr = 0;itr < para.size();itr++)
            {
                data.push_back((UBYTE)para[itr]);
                data.push_back(0x00);
            }
            _mode = FND_UNILEF;
            _index = 0;
            _data = data;
            break;
        }
        case FND_UNIBEF:
        {
            for(itr = 0;itr < para.size();itr++)
            {
                data.push_back(0x00);
                data.push_back((UBYTE)para[itr]);
            }
            _mode = FND_UNIBEF;
            _index = 0;
            _data = data;
            break;
        }
    };

    return true;
}

void find::coutValue()
{
    UWORD itr;

    switch(_mode)
    {
        case FND_HEX:
        {
            for(itr = 0;itr < _data.size();itr++)
            {
                std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)_data[itr] << std::dec;
            }
            break;
        }
        case FND_ASCII:
        {
            for(itr = 0;itr < _data.size();itr++)
            {
                std::cout << (BYTE)_data[itr];
            }
            break;
        }
        case FND_UNILEF:
        {
            for(itr = 0;itr < _data.size();itr+=2)
            {
                std::cout << (BYTE)_data[itr];
            }
            break;
        }
        case FND_UNIBEF:
        {
            for(itr = 1;itr < _data.size();itr+=2)
            {
                std::cout << (BYTE)_data[itr];
            }
            break;
        }
    }
}

bool find::check(UBYTE b)
{
    if(_data[_index] == b)
    {
        _index++;
        if(_index == _data.size())
        {
            _index = 0;
            return true;
        }
    } else {
        _index = 0;
        return false;
    }

    return false;
}

void find::reset(void)
{
    _index = 0;
}
