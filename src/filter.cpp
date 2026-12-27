/***************************************************************************************************************
 *
 *  forex - forensic explorer                                                                           v0.9.3b
 *
 *  Datei: filter.cpp
 *  Verwaltet den Filter für Kluster-Nummer, Dateigröße und Datum
 *
 *  Copyright (c) 2025-2027 sceptical
 *
 *  Dieses Programm unterliegt der MIT-Lizenz, siehe license.txt
 *
 ***************************************************************************************************************/

#ifndef FILTER_CPP
#define FILTER_CPP

#include "include/filter.h"

UQWORD filter::_strtoint(std::string value)
{
    UWORD itr;
    UQWORD ret = 0;
    std::stringstream ss(value);

    for(itr = 0;itr < value.size();itr++)
    {
        if( (value[itr] < '0') || (value[itr] > '9') ) return ret;
    }

    ss >> ret;

    return ret;
}

bool filter::_validDate(date_info &date)
{
    bool bleapyear;
    int dayspermonth[] = {0,31,28,31,30,31,30,31,31,30,31,30,31};

    if( (date.year < 1970) || (date.year > 9999) ) return false;
    if( (date.month < 1) || (date.month > 12) ) return false;

    bleapyear = ((date.year % 4 == 0) && (date.year % 100 != 0)) || (date.year % 400 == 0);
    if(bleapyear) dayspermonth[2] = 29;

    if( (date.day < 1) || (date.day > dayspermonth[date.month]) ) return false;

    return true;
}

bool filter::_extractDate(std::string strdate,date_info &date)
{
    UBYTE itr;

    if(strdate.size() != 10) return false;
    if( (strdate[4] != ':') || (strdate[7] != ':') ) return false;
    for(itr = 0;itr < 10;itr++) {
        if (itr == 4 || itr == 7) continue;
        if (!std::isdigit((unsigned char)(strdate[itr]))) return false;
    }

    date.year  = std::stoi(strdate.substr(0, 4));
    date.month = std::stoi(strdate.substr(5, 2));
    date.day   = std::stoi(strdate.substr(8, 2));

    if(!_validDate(date)) return false;

    return true;
}

bool filter::_checkDateOrder(date_info min,date_info max)
{
    if(min.year != max.year) {
        if(min.year > max.year) return false;
    } else {
        if(min.month != max.month) {
            if(min.month > max.month) return false;
        } else {
            if(min.day > max.day) return false;
        }
    }

    return true;
}

filter::filter(void)
{
    _fltrcurrent._bcluster = false;
    _fltrcurrent._bsize = false;
    _fltrcurrent._bdate = false;
    _fltrcurrent._cmin = 0;
    _fltrcurrent._cmax = 0;
}

void filter::init(UQWORD cmin,UQWORD cmax)
{
    if(cmin > cmax) return;

    _fltrcurrent._cmin = cmin;
    _fltrcurrent._cmax = cmax;
}

void filter::saveFilter(void)
{
    _fltrsaved = _fltrcurrent;
}

void filter::restoreFilter(void)
{
    _fltrcurrent = _fltrsaved;
}

bool filter::setCluster(std::string cluster)
{
    BYTE c;
    UWORD itr;
    UQWORD cfirst = 0;
    UQWORD clast = 0;
    std::string strfirst,strlast;
    bool lmode;

    if( (cluster[0] < '0') || (cluster[0] > '9') )
    {
        c = cluster[0];
        cluster.erase(0,1);
        cfirst = _strtoint(cluster);
        if( (cfirst < _fltrcurrent._cmin) || (cfirst > _fltrcurrent._cmax) ) return false;
        if(c == '=')
        {
            _fltrcurrent._cfirst = cfirst;
            _fltrcurrent._clast = cfirst;
            _fltrcurrent._bcluster = true;
            return true;
        }
        if(c == '<')
        {
            _fltrcurrent._cfirst = _fltrcurrent._cmin;
            if(clast == _fltrcurrent._cmin)
            {
                _fltrcurrent._clast = _fltrcurrent._cmin;
            } else {
                _fltrcurrent._clast = cfirst - 1;
            }
            _fltrcurrent._bcluster = true;
            return true;
        }
        if(c == '>')
        {
            if(cfirst == _fltrcurrent._cmax)
            {
                _fltrcurrent._cfirst = _fltrcurrent._cmax;
            } else {
                _fltrcurrent._cfirst = cfirst + 1;
            }
            _fltrcurrent._clast = _fltrcurrent._cmax;
            _fltrcurrent._bcluster = true;
            return true;
        }
        return false;
    } else {
        lmode = false;
        for(itr = 0;itr < cluster.size();itr++)
        {
            if(cluster[itr] == '-')
            {
                lmode = true;
            } else {
                if(lmode)
                {
                    strlast.push_back(cluster[itr]);
                } else {
                    strfirst.push_back(cluster[itr]);
                }
            }
        }
        if(!strfirst.size() || !strlast.size()) return false;
        cfirst = _strtoint(strfirst);
        clast = _strtoint(strlast);
        if(cfirst > clast) return false;
        if( (cfirst < _fltrcurrent._cmin) || (clast > _fltrcurrent._cmax) ) return false;
        _fltrcurrent._cfirst = cfirst;
        _fltrcurrent._clast = clast;
    }

    _fltrcurrent._bcluster = true;

    return true;
}

bool filter::setSize(std::string size)
{
    BYTE c;
    UWORD itr;
    UQWORD smin = 0;
    UQWORD smax = 0;
    std::string strmin,strmax;
    bool lmode;

    if( (size[0] < '0') || (size[0] > '9') )
    {
        c = size[0];
        size.erase(0,1);
        smin = _strtoint(size);
        if(c == '=')
        {
            _fltrcurrent._smin = smin;
            _fltrcurrent._smax = smin;
            return true;
        }
        if(c == '<')
        {
            _fltrcurrent._smin = 0;
            _fltrcurrent._smax = 0;
            if(smin) _fltrcurrent._smax = smin - 1;
            return true;
        }
        if(c == '>')
        {
            _fltrcurrent._smin = smin + 1;
            _fltrcurrent._smax = 4294967296;
            return true;
        }
        return false;
    } else {
        lmode = false;
        for(itr = 0;itr < size.size();itr++)
        {
            if(size[itr] == '-')
            {
                lmode = true;
            } else {
                if(lmode)
                {
                    strmax.push_back(size[itr]);
                } else {
                    strmin.push_back(size[itr]);
                }
            }
        }
        if(!strmin.size() || !strmax.size()) return false;
        smin = _strtoint(strmin);
        smax = _strtoint(strmax);
        if(smin > smax) return false;
        _fltrcurrent._smin = smin;
        _fltrcurrent._smax = smax;
    }

    _fltrcurrent._bsize = true;

    return true;
}

void filter::resetCluster(void)
{
    _fltrcurrent._bcluster = false;
}

void filter::resetSize(void)
{
    _fltrcurrent._bsize = false;
}

bool filter::setDate(std::string date)
{
    BYTE c;
    UWORD itr;
    bool lmode;
    date_info datemin,datemax;
    std::string strmin,strmax;

    if( (date[0] < '0') || (date[0] > '9') )
    {
        c = date[0];
        date.erase(0,1);
        if(!_extractDate(date,datemin)) return false;
        if(c == '=')
        {
            _fltrcurrent._datefrom = datemin;
            _fltrcurrent._dateto = datemin;
            _fltrcurrent._bdate = true;
            return true;
        }
        if(c == '<')
        {
            _fltrcurrent._datefrom.year = 1970;
            _fltrcurrent._datefrom.month = 1;
            _fltrcurrent._datefrom.day = 1;
            _fltrcurrent._dateto = datemin;
            _fltrcurrent._bdate = true;
            return true;

        }
        if(c == '>')
        {
            _fltrcurrent._datefrom = datemin;
            _fltrcurrent._dateto.year = 9999;
            _fltrcurrent._dateto.month = 12;
            _fltrcurrent._dateto.day = 31;
            _fltrcurrent._bdate = true;
            return true;
        }
        return false;
    } else {
        lmode = false;
        for(itr = 0;itr < date.size();itr++)
        {
            if(date[itr] == '-')
            {
                lmode = true;
            } else {
                if(lmode)
                {
                    strmax.push_back(date[itr]);
                } else {
                    strmin.push_back(date[itr]);
                }
            }
        }
        if(!strmin.size() || !strmax.size()) return false;
        if(!_extractDate(strmin,datemin)) return false;
        if(!_extractDate(strmax,datemax)) return false;
        if(!_checkDateOrder(datemin,datemax)) return false;
        _fltrcurrent._datefrom = datemin;
        _fltrcurrent._dateto = datemax;
    }

    _fltrcurrent._bdate = true;

    return true;
}

void filter::resetDate(void)
{
    _fltrcurrent._bdate = false;
}

void filter::resetAll(void)
{
    resetCluster();
    resetSize();
    resetDate();
}

bool filter::validCluster(UQWORD cluster)
{
    if(!_fltrcurrent._bcluster) return true;

    if( (cluster >= _fltrcurrent._cfirst) && (cluster <= _fltrcurrent._clast) )
    {
        return true;
    } else {
        return false;
    }
}

bool filter::validSize(UQWORD size)
{
    if(!_fltrcurrent._bsize) return true;

    if( (size >= _fltrcurrent._smin) && (size <= _fltrcurrent._smax) )
    {
        return true;
    } else {
        return false;
    }
}

bool filter::validDate(date_info date)
{
    if(!_fltrcurrent._bdate) return true;

    if( (date.year > _fltrcurrent._dateto.year) || (date.year < _fltrcurrent._datefrom.year) )
    {
        return false;
    } else {
        if( (date.month > _fltrcurrent._dateto.month) || (date.month < _fltrcurrent._datefrom.month) )
        {
            return false;
        } else {
            if( (date.day > _fltrcurrent._dateto.day) || (date.day < _fltrcurrent._datefrom.day) )
            {
                return false;
            }
        }
    }

    return true;
}

void filter::coutFilter(void)
{
    if(_fltrcurrent._bcluster)
    {
        std::cout << COLOR_BLUE << "Cluster            " << COLOR_RESET << _fltrcurrent._cfirst << "-" << _fltrcurrent._clast << std::endl;
    } else {
        std::cout << COLOR_BLUE << "Cluster            " << COLOR_RESET << "Disabled" << std::endl;
    }
    if(_fltrcurrent._bsize)
    {
        std::cout << COLOR_BLUE << "Size               " << COLOR_RESET << _fltrcurrent._smin << "-" << _fltrcurrent._smax << std::endl;
    } else {
        std::cout << COLOR_BLUE << "Size               " << COLOR_RESET << "Disabled" << std::endl;
    }
    if(_fltrcurrent._bdate)
    {
        std::cout << COLOR_BLUE << "Date               " << COLOR_RESET;
        std::cout << _fltrcurrent._datefrom.year << ":";
        std::cout << std::right << std::setfill('0') << std::setw(2) << (int)_fltrcurrent._datefrom.month << ":";
        std::cout << std::right << std::setfill('0') << std::setw(2) << (int)_fltrcurrent._datefrom.day << " - ";
        std::cout << _fltrcurrent._dateto.year << ":";
        std::cout << std::right << std::setfill('0') << std::setw(2) << (int)_fltrcurrent._dateto.month << ":";
        std::cout << std::right << std::setfill('0') << std::setw(2) << (int)_fltrcurrent._dateto.day;
        std::cout << std::endl;
    } else {
        std::cout << COLOR_BLUE << "Date               " << COLOR_RESET << "Disabled" << std::endl;
    }
}

bool filter::isFilter(void)
{
    if(_fltrcurrent._bcluster) return true;
    if(_fltrcurrent._bsize) return true;
    if(_fltrcurrent._bdate) return true;

    return false;
}

filter::~filter(void)
{
    ;
}

#endif
