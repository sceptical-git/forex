/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: user_interface.cpp
 *  Verwaltung des Prompts, der Umleitung von Ausgaben in Dateien sowie Hilfsfunktionen für
 *  Ein-/Ausgabe und Weiteres.
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizens, siehe license.txt.
 *
 ***************************************************************************************************************/

#ifndef USER_INTERFACE_CPP
#define USER_INTERFACE_CPP

#include "include/user_interface.h"

user_interface::user_interface(void)
{
    _prompt = ">";
}

void user_interface::init(void)
{
    _fopen = false;
}

void user_interface::enableFout(std::string &fname)
{
    _fout.open(fname);
    _foutBuf = std::cout.rdbuf();
    std::cout.rdbuf(_fout.rdbuf());
    _fopen = true;
}

void user_interface::disableFout(void)
{
    std::cout.rdbuf(_foutBuf);
    _fout.close();
    _fopen = false;
}

void user_interface::_setBufferCout(bool b)
{
    if(_fopen)
    {
        if(b) {std::cout.rdbuf(_foutBuf);}
        else {std::cout.rdbuf(_fout.rdbuf());}
    }
}

void user_interface::_tolower(std::string &str)
{
    UWORD itr;

    for(itr = 0;itr < str.size();itr++)
    {
        if( (str[itr] >= 'A') && (str[itr] <= 'Z') ) str[itr] = str[itr] + 32;
    }
}

void user_interface::_toupper(std::string &str)
{
    UWORD itr;

    for(itr = 0;itr < str.size();itr++)
    {
        if( (str[itr] >= 'a') && (str[itr] <= 'z') ) str[itr] = str[itr] - 32;
    }
}

UBYTE user_interface::_tosel(std::string &str)
{
    UBYTE ret;
    UWORD itr = 0;
    std::string number;

    number.clear();
    for(itr = 0;itr < str.size();itr++)
    {
        if( (str[itr] >= '0') &&  (str[itr] <= '9') ) number.push_back(str[itr]);
    }

    if(!number.size()) return 255;

    for(itr = 0;itr < number.size();itr++)
    {
        if(number[itr] != '0') break;
    }

    if(itr == number.size()) return 0;

    if(itr == (number.size() - 1))
    {
        ret = number[itr] - 48;
    } else {
        ret = (number[itr] - 48) * 10;
        ret += (number[itr+1] - 48);
    }

    return ret;
}

void user_interface::prompt(void)
{
    std::cout << _prompt << " ";
}

void user_interface::saveinitPrompt(void)
{
    _initprompt = _prompt;
}

void user_interface::initPrompt(void)
{
    _prompt = _initprompt;
}

void user_interface::savePrompt(void)
{
    _prompttmp = _prompt;
}

void user_interface::restorePrompt(void)
{
    _prompt = _prompttmp;
}

void user_interface::setPrompt(std::string &prompt)
{
    _prompt = prompt;
}

void user_interface::getPrompt(std::string &prompt)
{
    prompt = _prompt;
}

void user_interface::pushDir(const std::string &dir)
{
    _prompt.pop_back();
    if(_prompt.size()) _prompt.push_back('/');
    _prompt += dir;
    _prompt.push_back('>');
}

void user_interface::popDir(void)
{
    int itr;

    for(itr = _prompt.size() - 1;(_prompt[itr] != '/') && (itr > -1);itr--) {;}
    if(itr != 0)
    {
        _prompt.erase(itr,_prompt.back());
        _prompt.push_back('>');

    }
}

bool user_interface::strtoint(std::string &str,UQWORD &val)
{
    UWORD itr;

    for(itr = 0;itr < str.size();itr++)
    {
        if( (str[itr] < '0') && (str[itr] > '9') ) return false;
    }

    std::stringstream stream(str);
    stream >> val;

    return true;
}

bool user_interface::strtoint(std::string &str,UQWORD &val1,UQWORD &val2)
{
    UWORD itr;

    std::string first;
    std::string last;

    val1 = 0;
    val2 = 0;

    for(itr = 0;itr < str.size();itr++)
    {
        if( (str[itr] < '0') && (str[itr] > '9') ) return false;
        if(str[itr] == '-')
        {
            first = last;
            last.clear();
        } else {
            last.push_back(str[itr]);
        }
    }

    std::stringstream stream1(first);
    stream1 >> val1;
    std::stringstream stream2(last);
    stream2 >> val2;

    return true;
}

void user_interface::cutString(std::string &str,UWORD val)
{
	if(str.size() > val)
	{
		str = str.substr(0,val);
		str[val-1] = '.';
		str[val-2] = '.';
	}
}

UBYTE user_interface::inputSelection(void)
{
    std::string sel;
    UBYTE ret;

    std::getline(std::cin,sel);
    ret = _tosel(sel);
    while(ret == 255) {
        std::cout << "Please enter a number" << std::endl;
        std::getline(std::cin,sel);
        ret = _tosel(sel);
    };

    return ret;
}

void user_interface::inputCommand(std::vector<std::string> &command)
{
    std::string buffer;
    int itr;
    int commandsize;
    bool sm;
    std::string para;

    if(_commands.size())
    {
        buffer = _commands[0];
        _commands.erase(_commands.begin());
    } else {
        if(!_fopen)
        {
            prompt();
        } else {
            _setBufferCout(true);
            prompt();
            _setBufferCout(false);
        }
        std::getline(std::cin,buffer);
    }

    commandsize = buffer.size();

    if(buffer[0] == ' ')
    {
        sm = true;
    } else {
        sm = false;
    }

    command.clear();
    for(itr = 0;itr < commandsize;itr++)
    {
        if(sm)
        {
            if(buffer[itr] != ' ')
            {
                para.clear();
                para.push_back(buffer[itr]);
                sm = false;
            }
        } else {
            if(buffer[itr] == ' ')
            {
                command.push_back(para);
                para.clear();
                sm = true;
            } else {
                para.push_back(buffer[itr]);
            }
        }
    }

    if(!sm) command.push_back(para);

    _tolower(command[0]);
}

void user_interface::addCommand(std::string command)
{
    _commands.push_back(command);
}

void user_interface::clear(void)
{
    std::cout << "\033[2J\033[3J\033[H" << std::flush;
}

int user_interface::getKey(void)
{
    struct termios oldt, newt;
    tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~(ICANON | ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    char c;
    if (read(STDIN_FILENO, &c, 1) != 1) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        return -1;
    }

    if (c == '\r' || c == '\n') {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        return KEY_ENTER;
    }

    if (c == '\033') {
        char seq[2]; // Wichtig: Array mit 2 Plätzen!
        newt.c_cc[VMIN] = 0;
        newt.c_cc[VTIME] = 1; // 100 ms Timeout für Folgezeichen
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);

        // Zwei Folgezeichen getrennt in seq[0] und seq[1] einlesen
        if (read(STDIN_FILENO, &seq[0], 1) == 1 && read(STDIN_FILENO, &seq[1], 1) == 1) {
            if (seq[0] == '[' || seq[0] == 'O') {
                tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
                switch (seq[1]) {
                    case 'A': return KEY_ARROW_UP;
                    case 'B': return KEY_ARROW_DOWN;
                    case 'C': return KEY_ARROW_RIGHT;
                    case 'D': return KEY_ARROW_LEFT;
                }
            }
        }
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        return KEY_ESC;
    }

    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    return static_cast<unsigned char>(c);
}

bool user_interface::waitForKey(void)
{
    int sel;

    std::cout << "-- Press " << COLOR_BLUE << "[c]" << COLOR_RESET << " to cancel or any other key to continue --" << std::endl;

    sel = getKey();

    if( (sel == 'c') || (sel == 'C') )
    {
        return false;
    } else {
        return true;
    }
}

void user_interface::getSize(UQWORD size,size_info &sii)
{
    double kbyte = (double)size / 1024.0;
    double mbyte = (double)size / 1048576.0;
    double gbyte = (double)size / 1073741824.0;

    if(!size)
    {
        sii.size = size;
        sii.type = SIZE_BYTE;
        return;
    }

    if(gbyte > 1.0)
    {
        sii.size = gbyte;
        sii.type = SIZE_GBYTE;
    } else {
        if(mbyte > 1.0)
        {
            sii.size = mbyte;
            sii.type = SIZE_MBYTE;
        } else {
            if(kbyte > 1.0)
            {
                sii.size = kbyte;
                sii.type = SIZE_KBYTE;
            } else {
                sii.size = size;
                sii.type = SIZE_BYTE;
            }
        }
    }
}

void user_interface::coutSize(size_info &sii,bool shorted)
{
    switch(sii.type)
    {
        case SIZE_BYTE:
        {
            if(shorted)
            {
                std::cout << sii.size << "  B";
            } else {
                std::cout << std::fixed << std::setprecision(1) << std::left << std::setfill(' ') << std::setw(7) << sii.size << " B     ";
            }
            break;
        }
        case SIZE_KBYTE:
        {
            if(shorted)
            {
                std::cout << sii.size << " KB";
            } else {
                std::cout << std::left << std::setfill(' ') << std::setw(7) << std::fixed << std::setprecision(1) << sii.size << "KB     ";
            }
            break;
        }
        case SIZE_MBYTE:
        {
            if(shorted)
            {
                std::cout << sii.size << " MB";
            } else {
                std::cout << std::left << std::setfill(' ') << std::setw(7) << std::fixed << std::setprecision(1) << sii.size << "MB     ";
            }
            break;
        }
        case SIZE_GBYTE:
        {
            if(shorted)
            {
                std::cout << sii.size << " GB";
            } else {
                std::cout << std::left << std::setfill(' ') << std::setw(7) << std::fixed << std::setprecision(1) << sii.size << "GB     ";
            }
            break;
        }
    }
}

user_interface::~user_interface()
{;}


#endif
