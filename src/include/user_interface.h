#ifndef USER_INTERFACE_H
#define USER_INTERFACE_H

#include "forex.h"

#define         SIZE_BYTE                       0x00
#define         SIZE_KBYTE                      0x01
#define         SIZE_MBYTE                      0x02
#define         SIZE_GBYTE                      0x03

struct size_info
{
    double                                      size;
    UBYTE                                       type;
};

class user_interface
{
    private:
                std::string                     _prompt;
                std::string                     _prompttmp;
                std::string                     _initprompt;
                void                            _tolower(std::string &str);
                void                            _toupper(std::string &str);
                UBYTE                           _tosel(std::string &str);
                void                            _setBufferCout(bool b);
                std::vector<std::string>        _commands;
                std::ofstream                   _fout;
                std::streambuf*                 _foutBuf;
                bool                            _fopen;
    public:
                                                user_interface(void);
                void                            init(void);
                void                            enableFout(std::string &fname);
                void                            disableFout(void);
                void                            prompt(void);
                void                            getPrompt(std::string &prompt);
                void                            setPrompt(std::string &prompt);
                void                            initPrompt(void);
                void                            savePrompt(void);
                void                            saveinitPrompt(void);
                void                            restorePrompt(void);
                void                            pushDir(const std::string &dir);
                void                            popDir(void);
                UBYTE                           inputSelection(void);
                void                            inputCommand(std::vector<std::string> &command);
                bool                            strtoint(std::string &str,UQWORD &val);
                bool                            strtoint(std::string &str,UQWORD &val1,UQWORD &val2);
				void							cutString(std::string &str,UWORD val);
                void                            addCommand(std::string command);
                void                            clear(void);
                int                             getKey(void);
                bool                            waitForKey(void);
                void                            getSize(UQWORD size,size_info &sii);
                void                            coutSize(size_info &sii,bool shorted);
                                                ~user_interface();
};

#endif
