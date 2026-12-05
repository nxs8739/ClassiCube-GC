/* GameCube IPv4 DNS stub: bounded RFC 1035 wire-format helpers. */
#ifndef CC_GC_DNS_STUB_H
#define CC_GC_DNS_STUB_H
#include <stdint.h>
#include <string.h>
#define DNS_PACKET 512
#define DNS_ADDRS 5
#define DNS_CHAIN 8
#define DNS_BAD (-1)
#define DNS_NX (-2)
#define DNS_TRUNC (-3)
#define DNS_ALIAS (-4)
static unsigned dns_u16(const unsigned char *p) { return ((unsigned)p[0]<<8)|p[1]; }
static unsigned char dns_lower(unsigned char c) { return c >= 'A' && c <= 'Z' ? c+32 : c; }
static int dns_normalize(const char *in, char out[256]) {
    size_t n=strlen(in), label=0, i;
    if (n && in[n-1]=='.') n--;
    if (!n || n>253) return 0;
    for(i=0;i<n;i++) {
        unsigned char c=dns_lower((unsigned char)in[i]);
        if(c=='.') { if(!label) return 0; label=0; }
        else { if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_')||++label>63) return 0; }
        out[i]=(char)c;
    }
    out[n]=0; return label!=0;
}
static int dns_query(const char *name, unsigned id, unsigned char p[DNS_PACKET]) {
    char normalized[256]; const char *s,*e; size_t pos=12,n;
    if(!dns_normalize(name,normalized)) return 0;
    memset(p,0,12); p[0]=id>>8; p[1]=id; p[2]=1; p[5]=1;
    s=normalized;
    while(*s) { e=strchr(s,'.'); n=e?(size_t)(e-s):strlen(s); p[pos++]=(unsigned char)n; memcpy(p+pos,s,n); pos+=n; if(!e) break; s=e+1; }
    p[pos++]=0; p[pos++]=0; p[pos++]=1; p[pos++]=0; p[pos++]=1;
    return (int)pos;
}
/* Decode a DNS name; only backward compression pointers are accepted. */
static int dns_name(const unsigned char *p,size_t n,size_t *off,char out[256]) {
    size_t at=*off, end=0, used=0; unsigned jumps=0;
    for(;;) {
        unsigned c; size_t i;
        if(at>=n) return 0;
        c=p[at++];
        if((c&0xc0)==0xc0) {
            size_t target;
            if(at>=n || ++jumps>128) return 0;
            target=((c&63)<<8)|p[at++];
            if(target<12 || target>=at-2) return 0;
            if(!end) end=at;
            at=target; continue;
        }
        if(c&0xc0 || c>n-at) return 0;
        if(!c) { out[used]=0; *off=end?end:at; return 1; }
        if(used) { if(used>=253) return 0; out[used++]='.'; }
        if(used+c>253) return 0;
        for(i=0;i<c;i++) { unsigned char v=dns_lower(p[at++]); if(!((v>='a'&&v<='z')||(v>='0'&&v<='9')||v=='-'||v=='_')) return 0; out[used++]=(char)v; }
    }
}
/* Only A records owned by the question or its CNAME chain are accepted. */
static int dns_response(const unsigned char *p,size_t n,unsigned id,const char *host,unsigned char ips[DNS_ADDRS][4],char alias[256]) {
    char current[256],name[256],next[256]; size_t at=12,first; unsigned flags,answers,depth;
    if(n<12 || n>DNS_PACKET || dns_u16(p)!=id || !dns_normalize(host,current)) return DNS_BAD;
    flags=dns_u16(p+2); answers=dns_u16(p+6);
    if(!(flags&0x8000) || (flags&0x7800) || dns_u16(p+4)!=1) return DNS_BAD;
    if(!dns_name(p,n,&at,name) || strcmp(name,current) || n-at<4 || dns_u16(p+at)!=1 || dns_u16(p+at+2)!=1) return DNS_BAD;
    if(flags&0x0200) return DNS_TRUNC;
    if((flags&15)==3) return DNS_NX;
    if(flags&15) return DNS_BAD;
    first=at+4;
    for(depth=0;depth<DNS_CHAIN;depth++) {
        unsigned i,count=0; next[0]=0; at=first;
        for(i=0;i<answers;i++) {
            unsigned type,cls,len; size_t data,end;
            if(!dns_name(p,n,&at,name) || n-at<10) return DNS_BAD;
            type=dns_u16(p+at); cls=dns_u16(p+at+2); len=dns_u16(p+at+8); data=at+10;
            if(len>n-data) return DNS_BAD;
            end=data+len; at=end;
            if(cls!=1 || strcmp(name,current)) continue;
            if(type==1) {
                if(len!=4) return DNS_BAD;
                if(count<DNS_ADDRS) { unsigned j; for(j=0;j<count;j++) if(!memcmp(ips[j],p+data,4)) break; if(j==count) memcpy(ips[count++],p+data,4); }
            } else if(type==5) {
                char target[256];
                if(!dns_name(p,n,&data,target) || data!=end || !target[0] || (next[0]&&strcmp(next,target))) return DNS_BAD;
                strcpy(next,target);
            }
        }
        if(count) return next[0]?DNS_BAD:(int)count;
        if(!next[0]) { if(depth) { strcpy(alias,current); return DNS_ALIAS; } return DNS_NX; }
        if(!strcmp(next,current)) return DNS_BAD;
        strcpy(current,next);
    }
    return DNS_BAD;
}
#endif
