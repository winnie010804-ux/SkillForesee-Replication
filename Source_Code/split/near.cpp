// Exact threshold join over sets of 64-bit fingerprints of normalized 5-word shingles.
// For J >= 4/5, common shingles >= ceil(4*size/5) on BOTH sides.
// Consequently, the least common shingle is in the first floor(size/5)+1 entries on each side.
#include <iostream>
#include <vector>
#include <algorithm>
#include <string>
#include <cstring>
#include <fstream>
#include <unordered_map>
#include <sstream>
#include <cstdint>
using namespace std;
using U=uint64_t;
using Doc=vector<U>;
U mix(U v){
 v ^= v>>30; v*=0xbf58476d1ce4e5b9ULL;
 v ^= v>>27; v*=0x94d049bb133111ebULL;return v^(v>>31);
}
Doc grams(const string& s){
 vector<size_t> m{0};
 for(size_t i=0;i<s.size();++i)if(s[i]==' ')m.push_back(i+1);
 m.push_back(s.size()+1);
 Doc a;
 const size_t k=min(size_t(5),m.size()-1);
 for(size_t i=0;i+k<m.size();++i){
   U v=14695981039346656037ULL;
#ifdef SECOND
   v^=123456789012345ULL;
#endif
   for(size_t j=m[i];j+1<m[i+k];++j)v=(v^static_cast<unsigned char>(s[j]))*1099511628211ULL;
   a.push_back(mix(v));
 }
 sort(a.begin(),a.end());a.erase(unique(a.begin(),a.end()),a.end());
 return a;
}
bool near80(const Doc&a,const Doc&b){
 size_t need=(4*(a.size()+b.size())+8)/9;
 if(need>min(a.size(),b.size()))return false;
 size_t i=0,j=0;
 while(need && a.size()-i>=need && b.size()-j>=need){
  if(a[i]==b[j]){--need;++i;++j;}
  else if(a[i]<b[j])++i;
  else ++j;
 }
 return need==0;
}
int main(){
 unordered_map<U,vector<int>> idx;
 vector<Doc> docs;
 vector<int> last; int ticket=0;
 for(string path:{"dev.norm","candidate.norm"}){
  ifstream f(path);
  if(!f)return 1;
  string line;
  while(getline(f,line)){
   auto pos=line.find('\t');
   if(pos==string::npos)return 2;
   Doc a=grams(line.substr(pos+1));
   int id=docs.size(); ++ticket;
   size_t lim=min(a.size(),a.size()/5+1);
   if(path=="candidate.norm"){
     bool reject=false;
     for(size_t i=0;i<lim && !reject;++i){
       auto it=idx.find(a[i]); if(it==idx.end())continue;
       for(auto j:it->second){
        if(last[j]==ticket)continue;
        last[j]=ticket;
        if(near80(a,docs[j])){reject=true;break;}
       }
     }
     cout<<line.substr(0,pos)<<'\t'<<reject<<'\n';
     if(reject)continue;
   }
   for(size_t i=0;i<lim;++i)idx[a[i]].push_back(id);
   docs.push_back(std::move(a));last.push_back(-1);
  }
 }
}
