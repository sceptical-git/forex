#ifndef COMMANDS_H
#define COMMANDS_H

#include "forex.h"
#include "hal.h"
#include "filter.h"
#include "find.h"
#include "fat_driver.h"
#include "user_interface.h"
#include "linux_interface.h"
#include "fatcom.h"

void commandHelp(std::vector<std::string> &command);
void commandInfo(void);
void commandChain(std::vector<std::string> &command);
void commandCd(std::vector<std::string> &command);
void commandRecur(std::vector<std::string> &command);
void commandDir(std::vector<std::string> &command);
void commandCluster(std::vector<std::string> &command);
void commandMap(std::vector<std::string> &command);
void commandSlack(std::vector<std::string> &command);
void commandExtract(std::vector<std::string> &command);
void commandRecover(std::vector<std::string> &command);
void commandScan(std::vector<std::string> &command);
void commandSnap(std::vector<std::string> &command);
void commandPath(std::vector<std::string> &command);
void commandFout(std::vector<std::string> &command);
void commandEcho(std::vector<std::string> &command);
void commandReport(void);
void commandFilter(std::vector<std::string> &command);
void commandFind(std::vector<std::string> &command);
void commandCext(std::vector<std::string> &command);
void commandCrec(std::vector<std::string> &command);

#endif
