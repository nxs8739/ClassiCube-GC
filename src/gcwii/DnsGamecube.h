/* libbba private layout is checked by the patch installer against DWARF.
   Snapshot DHCP data after if_config; no changes to libbba or its DHCP state. */
#include "DnsStub.h"
struct netif;
extern struct netif *netif_default;
static uint32_t gc_dns_servers[2];
static unsigned gc_dns_count;
static void GC_DnsInit(void) {
    const unsigned char *dhcp = NULL;
    uint32_t count=0, ip;
    unsigned i;
    gc_dns_count=0;
    if(!netif_default) return;
    memcpy(&dhcp,(const unsigned char*)netif_default+32,sizeof(dhcp));
    if(!dhcp) return;
    memcpy(&count,dhcp+64,4);
    if(count>2) return;
    for(i=0;i<count;i++) {
        memcpy(&ip,dhcp+68+i*4,4);
        if(ip && ip!=0xffffffffU) gc_dns_servers[gc_dns_count++]=ip;
    }
}
static int GC_DnsExchange(uint32_t server,const char *host,unsigned char ips[DNS_ADDRS][4],char alias[256]) {
    unsigned char query[DNS_PACKET],reply[DNS_PACKET+1];
    struct sockaddr_in remote,from;
    socklen_t fromlen=sizeof(from);
    unsigned id=(unsigned)(Stopwatch_Measure() ^ (Stopwatch_Measure()>>16)) & 65535;
    int n=dns_query(host,id,query),s,r,mode=1;
    cc_bool ready=false;
    if(!n) return DNS_BAD;
    memset(&remote,0,sizeof(remote)); remote.sin_family=AF_INET; remote.sin_port=SockAddr_EncodePort(53); remote.sin_addr.s_addr=server;
    s=net_socket(AF_INET,SOCK_DGRAM,0);
    if(s<0) return DNS_BAD;
    r=DNS_BAD;
    if(net_connect(s,(struct sockaddr*)&remote,sizeof(remote))<0) goto done;
    if(net_ioctl(s,FIONBIO,&mode)<0 || net_send(s,query,n,0)!=n) goto done;
    if(Socket_Poll(s,2000,SOCKET_POLL_READ,&ready) || !ready) goto done;
    memset(&from,0,sizeof(from));
    n=net_recvfrom(s,reply,sizeof(reply),0,(struct sockaddr*)&from,&fromlen);
    if(n<=0 || fromlen<sizeof(from) || from.sin_family!=AF_INET || from.sin_port!=remote.sin_port || from.sin_addr.s_addr!=server) goto done;
    r=dns_response(reply,n,id,host,ips,alias);
done:
    net_close(s); return r;
}
static cc_result GC_DnsResolve(const char *host,int port,cc_sockaddr *addrs,int *numValidAddrs) {
    char current[256],alias[256]; unsigned char ips[DNS_ADDRS][4];
    unsigned depth,i; int result=DNS_BAD,j;
    *numValidAddrs=0;
    if(!gc_dns_count || !dns_normalize(host,current)) return SOCK_ERR_UNKNOWN_HOST;
    for(depth=0;depth<DNS_CHAIN;depth++) {
        for(i=0;i<gc_dns_count;i++) {
            result=GC_DnsExchange(gc_dns_servers[i],current,ips,alias);
            if(result>0 || result==DNS_ALIAS || result==DNS_NX) break;
        }
        if(result==DNS_ALIAS) { if(!strcmp(current,alias)) break; strcpy(current,alias); continue; }
        if(result<=0) break;
        for(j=0;j<result && j<SOCKET_MAX_ADDRS;j++) {
            struct sockaddr_in addr;
            memset(&addr,0,sizeof(addr)); addr.sin_family=AF_INET; addr.sin_port=SockAddr_EncodePort(port);
            memcpy(&addr.sin_addr.s_addr,ips[j],4); memcpy(addrs[j].data,&addr,sizeof(addr)); addrs[j].size=sizeof(addr);
        }
        *numValidAddrs=j; return 0;
    }
    return SOCK_ERR_UNKNOWN_HOST;
}
