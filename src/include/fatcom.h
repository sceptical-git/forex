#ifndef FATCOM_H
#define FATCOM_H

#include "forex.h"
#include "hal.h"
#include "filter.h"
#include "find.h"
#include "fat_driver.h"
#include "user_interface.h"
#include "linux_interface.h"
#include "commands.h"

void fat_hexdumb(UWORD sector,UWORD marker = 0xFFFF);
bool fat_freeols(UWORD nols);
bool fat_freeram(UWORD ramsector,UWORD fend);
void fatChain(std::vector<std::string> &command);
void fatRecur(std::vector<std::string> &command);
void fatDir(std::vector<std::string> &command);
void fatCd(std::vector<std::string> &command);
void fatCluster(std::vector<std::string> &command);
void fatMap(std::vector<std::string> &command);
void fatSlack(std::vector<std::string> &command);
void fatExtract(std::vector<std::string> &command);
void fatRecover(std::vector<std::string> &command);
void fatEScan(std::vector<std::string> &command);
void fatScan(std::vector<std::string> &command);
void fatSnap(std::vector<std::string> &command);

#endif
