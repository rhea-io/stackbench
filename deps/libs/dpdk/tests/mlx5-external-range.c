#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef ALLOW_EXPERIMENTAL_API
#define ALLOW_EXPERIMENTAL_API
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <endian.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_dev.h>
#include <rte_memory.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_vfio.h>
#include <rte_pmd_mlx5.h>

#define ARENA (16UL<<20)
#define PAGE (2UL<<20)
#define COUNT 1024
#define STEP 4096UL
#define FRAME 96
static unsigned char *rxarena,*txarena;
static uint16_t port;
static uint64_t good,bad,echoes,replaced,high_seen;
static unsigned char side[COUNT];
static int fixed;
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static void fail(const char *what){fprintf(stderr,"PROBE_FAIL %s: %s (%d)\n",what,rte_strerror(rte_errno),rte_errno);exit(2);}
#define CHECK(x,msg) do{if(!(x))fail(msg);}while(0)
static void readtext(const char *p,char *b,size_t n){FILE*f=fopen(p,"r");if(!f){perror(p);exit(3);}CHECK(fgets(b,n,f)!=NULL,p);fclose(f);b[strcspn(b,"\r\n")]=0;}
static void authorize(void){
 char a[128],b[128];const char*u=getenv("SB36_VM_UUID"),*boot=getenv("SB36_BOOT_ID");
 CHECK(geteuid()==0&&u&&boot,"guest authorization env");
 readtext("/sys/class/dmi/id/product_uuid",a,sizeof(a));CHECK(!strcasecmp(a,u),"VM UUID");
 readtext("/proc/sys/kernel/random/boot_id",a,sizeof(a));CHECK(!strcmp(a,boot),"boot ID");
 readtext("/sys/bus/pci/devices/0000:00:03.0/vendor",a,sizeof(a));CHECK(!strcmp(a,"0x15b3"),"mlx5 guest VF vendor");
 readtext("/sys/bus/pci/devices/0000:00:03.0/device",b,sizeof(b));CHECK(!strcmp(b,"0x1018"),"mlx5 guest VF ID");
 CHECK(access("/run/netns/sb-peer",F_OK)==0,"peer namespace");
}
static void *arena(const char *name){char p[160];snprintf(p,sizeof(p),"/dev/hugepages/%s-%ld",name,(long)getpid());int fd=open(p,O_CREAT|O_EXCL|O_RDWR,0600);CHECK(fd>=0,"hugetlb file");unlink(p);CHECK(ftruncate(fd,ARENA)==0,"hugetlb size");void*a=mmap(NULL,ARENA,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);close(fd);CHECK(a!=MAP_FAILED,"hugetlb mmap");memset(a,0,ARENA);return a;}
static void reg_arena(void *addr){rte_iova_t pages[ARENA/PAGE];for(unsigned i=0;i<ARENA/PAGE;i++){pages[i]=rte_mem_virt2phy((char*)addr+i*PAGE);CHECK(pages[i]!=RTE_BAD_IOVA&&pages[i]%PAGE==0,"actual 2MiB IOVA");}CHECK(rte_extmem_register(addr,ARENA,pages,ARENA/PAGE,PAGE)==0,"rte_extmem_register");}
static unsigned *index_of(struct rte_mbuf*m){return (unsigned*)rte_mbuf_to_priv(m);}
static void probe_set_buffer(struct rte_mbuf*m,unsigned char *a){m->buf_addr=a;rte_mbuf_iova_set(m,rte_mem_virt2iova(a));m->buf_len=2048;rte_pktmbuf_reset(m);}
static void init_rx(struct rte_mempool*mp,void*arg,void*obj,unsigned idx){(void)mp;(void)arg;struct rte_mbuf*m=obj;*index_of(m)=idx;probe_set_buffer(m,rxarena+PAGE+idx*STEP);}
static void init_tx(struct rte_mempool*mp,void*arg,void*obj,unsigned idx){(void)mp;(void)arg;struct rte_mbuf*m=obj;*index_of(m)=idx;probe_set_buffer(m,txarena+idx*STEP);}
static uint64_t readseq(const unsigned char*p){uint64_t x;memcpy(&x,p,8);return be64toh(x);}
static void reply(struct rte_mempool*pool,uint64_t seq){
 struct rte_mbuf*m=rte_pktmbuf_alloc(pool);if(!m){bad++;return;}unsigned idx=*index_of(m);probe_set_buffer(m,txarena+idx*STEP);
 unsigned char *p=(unsigned char*)rte_pktmbuf_append(m,FRAME);CHECK(p!=NULL,"TX room");
 const unsigned char dst[6]={0x52,0x54,0,0x51,0,2},src[6]={0x52,0x54,0,0x51,0,1};
 memcpy(p,dst,6);memcpy(p+6,src,6);p[12]=0x88;p[13]=0xb6;memcpy(p+14,"M5ECHO01",8);uint64_t q=htobe64(seq);memcpy(p+22,&q,8);
 for(unsigned i=30;i<FRAME;i++)p[i]=(unsigned char)((seq+i*17)&255);
 if(rte_eth_tx_burst(port,0,&m,1)==1)echoes++;else{rte_pktmbuf_free(m);bad++;}
}
int main(int argc,char**argv){
 authorize();CHECK(argc==3,"mode and output directory required");fixed=!strcmp(argv[1],"fixed");CHECK(fixed||!strcmp(argv[1],"generic-only"),"known mode");const char*out=argv[2];CHECK(strstr(out,"/media/sb36")==out,"guest output directory");alarm(18);
 char prefix[64];snprintf(prefix,sizeof(prefix),"mrprobe-%ld",(long)getpid());char *args[]={argv[0],"-l","0","-n","1","-a","0000:00:03.0","--huge-dir","/dev/hugepages","-m","128","--iova-mode","pa","--file-prefix",prefix,NULL};
 CHECK(rte_eal_init((int)(sizeof(args)/sizeof(args[0]))-1,args)>=0,"EAL init");CHECK(rte_eth_dev_count_avail()==1,"only owned server VF");CHECK(rte_eth_dev_get_port_by_name("0000:00:03.0",&port)==0,"server VF port");
 struct rte_eth_dev_info info;CHECK(rte_eth_dev_info_get(port,&info)==0,"port info");printf("DRIVER %s\n",info.driver_name);fflush(stdout);
 struct rte_eth_conf conf={0};conf.rxmode.mq_mode=RTE_ETH_MQ_RX_NONE;CHECK(rte_eth_dev_configure(port,1,1,&conf)==0,"port configure");
 rxarena=arena("mrprobe-rx");txarena=arena("mrprobe-tx");reg_arena(rxarena);reg_arena(txarena);
 int legacy=rte_vfio_container_dma_map(RTE_VFIO_DEFAULT_CONTAINER_FD,(uintptr_t)rxarena,rte_mem_virt2iova(rxarena),ARENA);
 CHECK(legacy!=0,"legacy VFIO path must be unavailable on bifurcated mlx5");
 CHECK(rte_dev_dma_map(info.device,rxarena,rte_mem_virt2iova(rxarena),ARENA)==0,"RX generic verbs DMA map");
 CHECK(rte_dev_dma_map(info.device,txarena,rte_mem_virt2iova(txarena),ARENA)==0,"TX generic verbs DMA map");printf("GENERIC_DMA_MAP_OK\n");fflush(stdout);
 struct rte_pktmbuf_pool_private priv={.mbuf_data_room_size=2048,.mbuf_priv_size=8};
 struct rte_mempool*rx=rte_mempool_create_empty("probe-rx",COUNT,sizeof(struct rte_mbuf)+8,0,sizeof(priv),SOCKET_ID_ANY,0);CHECK(rx,"RX empty pool");rte_pktmbuf_pool_init(rx,&priv);
 CHECK(rte_mempool_populate_virt(rx,(char*)rxarena,PAGE,PAGE,NULL,NULL)==COUNT,"RX external header pool");rte_mempool_obj_iter(rx,rte_pktmbuf_init,NULL);rte_mempool_obj_iter(rx,init_rx,NULL);
 struct rte_mempool*tx=rte_pktmbuf_pool_create("probe-tx",COUNT,0,8,2048,SOCKET_ID_ANY);CHECK(tx,"TX pool");rte_mempool_obj_iter(tx,init_tx,NULL);
 int invalid_zero=rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena,0);
 int invalid_align=rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena+1,ARENA-1);
 CHECK(invalid_zero==-EINVAL&&invalid_align==-EINVAL,"range argument rejection");
 int duplicate=0,conflict=0,attached=0,active=0;
 if(fixed){
  CHECK(rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena,ARENA)==0,"cold RX arena association");
  duplicate=rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena,ARENA);CHECK(duplicate==0,"idempotent declaration");
  conflict=rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena+PAGE,ARENA-PAGE);CHECK(conflict==-EEXIST,"conflicting declaration rejection");
 }
 CHECK(rte_eth_rx_queue_setup(port,0,512,SOCKET_ID_ANY,NULL,rx)==0,"RX queue setup");
 if(fixed){attached=rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena,ARENA);CHECK(attached==-EBUSY,"attached queue rejection");}
 CHECK(rte_eth_tx_queue_setup(port,0,512,SOCKET_ID_ANY,NULL)==0,"TX queue setup");
 CHECK(rte_eth_dev_start(port)==0,"port start");
 if(fixed){active=rte_pmd_mlx5_rx_mempool_register_range(port,rx,rxarena,ARENA);CHECK(active==-EBUSY,"active queue rejection");}
 char path[512];snprintf(path,sizeof(path),"%s/ready.json",out);FILE*f=fopen(path,"wx");CHECK(f,"ready file");fprintf(f,"{\"pid\":%ld,\"fixed\":%s}\n",(long)getpid(),fixed?"true":"false");fclose(f);
 double until=now()+(fixed?4:1.2);struct rte_mbuf*pkts[32];
 while(now()<until){unsigned n=rte_eth_rx_burst(port,0,pkts,32);for(unsigned i=0;i<n;i++){
  struct rte_mbuf*m=pkts[i];unsigned idx=*index_of(m);CHECK(idx<COUNT,"RX object identity");
  unsigned char*p=rte_pktmbuf_mtod(m,unsigned char*);int valid=m->pkt_len==FRAME&&m->data_len==FRAME&&p[12]==0x88&&p[13]==0xb5&&!memcmp(p+14,"M5PROBE1",8);
  uint64_t seq=valid?readseq(p+22):0;
  if(valid){for(unsigned j=30;j<FRAME;j++)if(p[j]!=(unsigned char)((seq+j*17)&255)){valid=0;break;}}
  if(valid){good++;if((unsigned char*)m->buf_addr>=rxarena+8*1024*1024)high_seen++;reply(tx,seq);}else if(m->data_len>=14&&p[12]==0x88&&p[13]==0xb5)bad++;
  side[idx]^=1;probe_set_buffer(m,rxarena+(side[idx]?8*1024*1024:PAGE)+idx*STEP);replaced++;rte_pktmbuf_free(m);
 }}
 struct rte_eth_stats stats;memset(&stats,0,sizeof(stats));CHECK(rte_eth_stats_get(port,&stats)==0,"stats");
 int stop=rte_eth_dev_stop(port);CHECK(stop==0,"port stop");
 int unmap_rx=rte_dev_dma_unmap(info.device,rxarena,rte_mem_virt2iova(rxarena),ARENA);int unmap_tx=rte_dev_dma_unmap(info.device,txarena,rte_mem_virt2iova(txarena),ARENA);
 CHECK(unmap_rx==0&&unmap_tx==0,"generic DMA unmap after stop");CHECK(rte_eth_dev_close(port)==0,"port close");
 unsigned rx_available=rte_mempool_avail_count(rx),tx_available=rte_mempool_avail_count(tx);CHECK(rx_available==COUNT&&tx_available==COUNT,"all mbufs returned after close");rte_mempool_free(rx);rte_mempool_free(tx);
 CHECK(rte_extmem_unregister(rxarena,ARENA)==0&&rte_extmem_unregister(txarena,ARENA)==0,"extmem unregister");munmap(rxarena,ARENA);munmap(txarena,ARENA);CHECK(rte_eal_cleanup()==0,"EAL cleanup");
 snprintf(path,sizeof(path),"%s/result.json",out);f=fopen(path,"wx");CHECK(f,"result file");
 fprintf(f,"{\"fixed\":%s,\"legacy_map_failed\":true,\"generic_maps_succeeded\":true,\"received_good\":%llu,\"bad\":%llu,\"echoes_sent\":%llu,\"replacements\":%llu,\"received_in_high_region\":%llu,\"imissed\":%llu,\"ierrors\":%llu,\"rx_nombuf\":%llu,\"duplicate\":%d,\"conflict\":%d,\"attached\":%d,\"active\":%d,\"all_mbufs_returned\":true,\"cleanup_ok\":true}\n",fixed?"true":"false",(unsigned long long)good,(unsigned long long)bad,(unsigned long long)echoes,(unsigned long long)replaced,(unsigned long long)high_seen,(unsigned long long)stats.imissed,(unsigned long long)stats.ierrors,(unsigned long long)stats.rx_nombuf,duplicate,conflict,attached,active);fclose(f);return fixed&&(!good||bad||!high_seen)?4:0;
}
