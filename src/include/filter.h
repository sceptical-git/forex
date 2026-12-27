#ifndef FILTER_H
#define FILTER_H

#include "forex.h"
#include "fat_driver.h"

struct _filter_values
{
        bool                _bcluster;
        UQWORD              _cfirst;
        UQWORD              _clast;
        bool                _bsize;
        UQWORD              _smin;
        UQWORD              _smax;
        bool                _bdate;
        date_info           _datefrom;
        date_info           _dateto;
        UQWORD              _cmin;
        UQWORD              _cmax;
};

class filter
{
    private:
        _filter_values      _fltrcurrent;
        _filter_values      _fltrsaved;
        UQWORD              _strtoint(std::string value);
        bool                _extractDate(std::string string,date_info &date);
        bool                _checkDateOrder(date_info min,date_info max);
        bool                _validDate(date_info &date);

    public:
                            filter(void);
        void                init(UQWORD cmin,UQWORD cmax);
        void                saveFilter(void);
        void                restoreFilter(void);
        bool                setCluster(std::string cluster);
        bool                setSize(std::string size);
        bool                setDate(std::string date);
        void                resetAll(void);
        void                resetCluster(void);
        void                resetSize(void);
        void                resetDate(void);
        bool                validCluster(UQWORD cluster);
        bool                validSize(UQWORD size);
        bool                validDate(date_info date);
        void                coutFilter(void);
        bool                isFilter(void);
                            ~filter();
};

#endif
