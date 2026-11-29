#include "openrgp/rgp_file.h"
#include <iostream>
#include <cstring>
using namespace openrgp;
int main(int argc, char** argv){
    // container test: load each supplied file, verify magic + chunk walk consistency
    if (argc < 2) {
        std::cerr << "usage: openrgp_test <capture>...\n";
        return 2;
    }
    int fails=0;
    for (int i = 1; i < argc; ++i) {
        const char* f = argv[i];
        Profile p; std::string err;
        if(!RgpFile::load(f,p,&err)){ std::cerr<<"FAIL load "<<f<<": "<<err<<"\n"; fails++; continue; }
        auto s=summarize(p);
        std::cout<<"OK "<<f<<"\n  gpu="<<s.gpu_name<<" se="<<s.num_se_traces
                 <<" codeobj="<<s.num_code_objects<<" pso="<<s.num_pso
                 <<" derived_spm="<<s.has_derived_spm<<"\n";
        // sanity: asic present, sqtt data pointers valid
        if(!p.asic){ std::cerr<<"  FAIL no asic\n"; fails++; }
        if(p.sqtt_data.size()!=p.sqtt_descs.size()){ std::cerr<<"  FAIL desc/data mismatch\n"; fails++; }
        for(auto* d: p.sqtt_data_ptr) if(!d){ std::cerr<<"  FAIL null sqtt ptr\n"; fails++; }
    }
    std::cout<<(fails? "FAILURES: ":"all passed: ")<<fails<<"\n";
    return fails?1:0;
}
