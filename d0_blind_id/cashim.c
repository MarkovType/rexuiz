// HTTP shim around crypto-keygen-standalone -P ca.d0sk -j req.d0iq -o resp.d0ir
// GET /?ca=0&key=<base64 d0iq>  ->  d0ir pack
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <signal.h>
int main(int argc, char **argv){
    if(argc!=4){fprintf(stderr,"usage: %s ca.d0sk port tmpdir\n",argv[0]);return 2;}
    const char *ca=argv[1]; int port=atoi(argv[2]); const char *tmp=argv[3];
    int s=socket(AF_INET,SOCK_STREAM,0); int one=1; setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_ANY); a.sin_port=htons(port);
    if(bind(s,(struct sockaddr*)&a,sizeof(a))<0){perror("bind");return 4;}
    listen(s,16); signal(SIGPIPE,SIG_IGN);
    printf("CA shim on :%d using %s\n",port,ca); fflush(stdout);
    char reqf[256], respf[256];
    for(;;){
        int c=accept(s,NULL,NULL); if(c<0) continue;
        char b[262144]; ssize_t n=read(c,b,sizeof(b)-1); if(n<=0){close(c);continue;} b[n]=0;
        char *key=strstr(b,"key="); if(!key){const char*e="HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\nConnection: close\r\n\r\nd0er no"; write(c,e,strlen(e)); close(c); continue;}
        key+=4; char *sp=strpbrk(key," \r\n&"); if(sp)*sp=0;
        // base64 decode
        static const char t[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        unsigned acc=0; int bits=0; char *dec=malloc(strlen(key)+4); size_t dl=0;
        for(char*p=key;*p;p++){const char*q=strchr(t,*p); if(!q)continue; acc=(acc<<6)|(unsigned)(q-t); bits+=6; if(bits>=8){bits-=8; dec[dl++]=(acc>>bits)&0xFF;}}
        snprintf(reqf,sizeof(reqf),"%s/req.%d.d0iq",tmp,c); snprintf(respf,sizeof(respf),"%s/resp.%d.d0ir",tmp,c);
        FILE*f=fopen(reqf,"wb"); fwrite(dec,1,dl,f); fclose(f); free(dec);
        char cmd[1024]; snprintf(cmd,sizeof(cmd),"/tmp/kk32 -P '%s' -j '%s' -o '%s' >/dev/null 2>&1",ca,reqf,respf);
        int rc=system(cmd);
        if(rc==0 && (f=fopen(respf,"rb"))){
            char resp[262144]; size_t rs=fread(resp,1,sizeof(resp),f); fclose(f);
            char hdr[256]; int hl=snprintf(hdr,sizeof(hdr),"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",rs);
            write(c,hdr,hl); write(c,resp,rs);
            printf("signed %zu -> %zu\n", dl, rs); fflush(stdout);
            unlink(reqf); unlink(respf);
        } else {
            const char*e="HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\nConnection: close\r\n\r\nd0er no"; write(c,e,strlen(e));
            printf("sign failed rc=%d\n",rc); fflush(stdout);
            unlink(reqf);
        }
        close(c);
    }
    return 0;
}
