#include "lt_socket.h"
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>

static int64_t millis(void) { struct timeval t; gettimeofday(&t, 0); return (int64_t)t.tv_sec * 1000 + t.tv_usec / 1000; }
static int wait_io(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t left = deadline - millis();
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = {fd, events, 0};
        int n = poll(&p, 1, (int)(left > 4000 ? 4000 : left));
        if (n > 0) return 0;
        if (n == 0) { errno = ETIMEDOUT; return -1; }
        if (errno != EINTR) return -1;
    }
}
int lt_request(const char *path, const char *command, char *out, size_t cap, char *err, size_t ec) {
    const char *stage="检查服务"; int fd = -1, rc = -1; size_t written = 0, used = 0;
    int64_t deadline = millis() + 4000;
    struct sockaddr_un a; struct stat st;
    struct in_addr target;
    int ping=command && !strncmp(command,"PING ",5) && strlen(command)<21 && inet_pton(AF_INET,command+5,&target)==1 && (ntohl(target.s_addr)>>22)==0x191;
    if (!path || !command || cap < 2 || ec < 1 || strlen(path) >= sizeof(a.sun_path) ||
        (!ping && strcmp(command,"LOGS") && strcmp(command,"TLS STRICT") && strcmp(command,"TLS TEST") && strcmp(command,"LOGIN") && strcmp(command,"ASK ON") && strcmp(command,"ASK OFF") && strcmp(command,"STATUS") && strcmp(command,"START") && strcmp(command,"STOP") && strcmp(command,"PEERS"))) { errno = EINVAL; goto done; }
    if (lstat(path,&st)) goto done;
    if (!S_ISSOCK(st.st_mode)) { errno = EINVAL; goto done; }
#ifdef __APPLE__
    if (st.st_uid != 0 || (st.st_mode & 0777) != 0660) { errno = EACCES; goto done; }
#endif
    stage="创建连接";
    fd = socket(AF_UNIX, SOCK_STREAM, 0); if (fd < 0) goto done;
#ifdef SO_NOSIGPIPE
    { int yes = 1; if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes))) goto done; }
#endif
    int flags = fcntl(fd, F_GETFL, 0); if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) goto done;
    memset(&a, 0, sizeof(a)); a.sun_family = AF_UNIX; strcpy(a.sun_path,path);
#ifdef __APPLE__
    a.sun_len = sizeof(a);
#endif
    stage="连接服务";
    if (connect(fd,(struct sockaddr *)&a,sizeof(a))) {
        if (errno != EINPROGRESS && errno != EAGAIN) goto done;
        if (wait_io(fd,POLLOUT,deadline)) goto done;
        int e=0; socklen_t n=sizeof(e); if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&n)) goto done;
        if (e) { errno=e; goto done; }
    }
#ifdef __APPLE__
    stage="验证服务身份";
    { uid_t uid; gid_t gid; if (getpeereid(fd,&uid,&gid) || uid != 0) { errno = EACCES; goto done; } }
#endif
    stage="发送请求";
    char request[24]; int length = snprintf(request,sizeof(request),"%s\n",command);
    while (written < (size_t)length) {
        if (wait_io(fd,POLLOUT,deadline)) goto done;
#ifdef MSG_NOSIGNAL
        ssize_t n=send(fd,request+written,length-written,MSG_NOSIGNAL);
#else
        ssize_t n=send(fd,request+written,length-written,0);
#endif
        if (n<0 && (errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)) continue;
        if(n<=0) { if(n==0) errno=EPIPE; goto done; } written += n;
    }
    stage="读取回复";
    while (used < cap-1) {
        if(wait_io(fd,POLLIN,deadline)) goto done;
        ssize_t n=recv(fd,out+used,cap-1-used,0);
        if(n<0 && (errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)) continue;
        if(n<=0) { if(n==0) errno=EPROTO; goto done; }
        for (ssize_t i=0;i<n;i++) {
            if(out[used+i]=='\0') { errno=EPROTO; goto done; }
            if(out[used+i]=='\n') { out[used+i]='\0'; rc=0; goto done; }
        }
        used+=n;
    }
    errno=EMSGSIZE;
done:
    if(rc) { int e=errno; const char *reason=strerror(e);
        if(e==ENOENT)reason="未找到服务套接字";
        if(e==EACCES || e==EPERM)reason="权限不足或安全检查失败";
        if(e==ECONNREFUSED)reason="服务未监听，请稍后刷新";
        if(e==ETIMEDOUT)reason="服务响应超时";
        snprintf(err,ec,"%s (%d) %s",stage,e,reason); if(cap) out[0]='\0'; }
    else err[0]='\0';
    if(fd>=0) close(fd);
    return rc;
}
