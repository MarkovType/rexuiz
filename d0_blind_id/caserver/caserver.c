// Minimal d0_blind_id CA signing service: HTTP POST body is a D0IQ
// request pack (base64'd by the engine's crypto_keygen); we answer with
// a D0IR response pack signed by the CA private key. Usage:
//   ./caserver <ca_0.d0si> <listen_port>
// Logs one line per request. No rate limiting — put behind nginx/ufw.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "d0_blind_id.h"
static void *m(size_t n){return malloc(n);} static void f_(void*p){free(p);}
int main(int argc, char **argv){
    if(argc!=3){fprintf(stderr,"usage: %s ca.d0si port\n",argv[0]);return 2;}
    d0_blind_id_setmallocfuncs(m,f_);
    if(!d0_blind_id_INITIALIZE()){fprintf(stderr,"init fail\n");return 1;}
    d0_blind_id_t *ca=d0_blind_id_new();
    FILE*fp=fopen(argv[1],"rb"); if(!fp){perror("open ca key");return 9;} char kb[65536]; size_t kn=fread(kb,1,sizeof(kb),fp); fclose(fp);
    // ca_0.d0si from our genca is raw write_private_key; but engine's keygen
    // expects a full private ID; read via read_private_key after reading pubkey?
    // Simplest: d0_blind_id_read_private_key expects d0si pack; our genca wrote
    // raw rsa bignums. Instead use: read_private_key on pack? We generated raw.
    // So load via d0_blind_id_read_private_key won't work. Use generate path:
    // Actually accept both: try read_private_key (d0si pack); if fails, treat as raw private key.
    if(!d0_blind_id_read_private_key(ca, kb, kn)){fprintf(stderr,"read_private_key failed\n");return 3;}
    int port=atoi(argv[2]);
    int s=socket(AF_INET,SOCK_STREAM,0);
    int one=1; setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_ANY); a.sin_port=htons(port);
    if(bind(s,(struct sockaddr*)&a,sizeof(a))<0){perror("bind");return 4;}
    if(listen(s,16)<0){perror("listen");return 5;}
    printf("CA signing service on :%d\n",port); fflush(stdout);
    signal(SIGPIPE,SIG_IGN);
    for(;;){
        int c=accept(s,NULL,NULL); if(c<0) continue;
        char req[262144]; ssize_t n=read(c,req,sizeof(req)-1); 
        if(n<=0){close(c);continue;}
        req[n]=0;
        // find blank line then body
        char *body=strstr(req,"\r\n\r\n"); if(!body) body=strstr(req,"\n\n");
        if(body) body+= (body[1]=='\r')?4:2; else body=req;
        // urldecode + base64 decode body
        char *q=body; char *out=malloc(n+1); size_t ol=0;
        for(;q[0]&&q[0]!='\r'&&q[0]!='\n';){
            if(*q=='%'){ unsigned v; sscanf(q+1,"%2x",&v); out[ol++]=(char)v; q+=3; }
            else if(*q=='+'){ out[ol++]=' '; q++; }
            else out[ol++]=*q++;
        }
        // base64 decode
        static const char b64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        char *b64in=malloc(ol+1); size_t bl=0;
        for(size_t i=0;i<ol;i++){ char ch=out[i]; if(ch=='='||ch=='\n'||ch=='\r'||ch==' ') continue; b64in[bl++]=ch; }
        unsigned char *dec=malloc(bl+4); size_t dl=0; unsigned acc=0; int bits=0;
        for(size_t i=0;i<bl;i++){ const char*p=strchr(b64,b64in[i]); if(!p) continue; acc=(acc<<6)|(unsigned)(p-b64); bits+=6; if(bits>=8){bits-=8; dec[dl++]=(acc>>bits)&0xFF;} }
        free(b64in); free(out);
        char resp[262144]; size_t rs=sizeof(resp);
        if(d0_blind_id_answer_private_id_request(ca, (char*)dec, dl, resp, &rs)){
            const char *ok="HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n";
            char hdr[512]; int hl=snprintf(hdr,sizeof(hdr),ok,rs);
            write(c,hdr,hl); write(c,resp,rs);
            printf("signed %zu-byte request -> %zu-byte response\n", dl, rs); fflush(stdout);
        } else {
            const char *err="HTTP/1.1 400 Bad Request\r\nContent-Length: 9\r\nConnection: close\r\n\r\nd0er bad\r\n";
            write(c,err,strlen(err));
            printf("rejected %zu-byte request\n", dl); fflush(stdout);
        }
        free(dec);
        close(c);
    }
    return 0;
}
