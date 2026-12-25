/* Test module: opens a TCP connection to the address in its arguments. */
#include <arpa/inet.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>
int pam_sm_authenticate(pam_handle_t *h, int f, int c, const char **v) {
  struct sockaddr_in a = {.sin_family = AF_INET};
  int s = socket(AF_INET, SOCK_STREAM, 0), ok;
  if (c < 2) return PAM_SERVICE_ERR;
  if (s < 0) { pam_syslog(h, LOG_ERR, "socket: %m"); return PAM_AUTHINFO_UNAVAIL; }
  inet_pton(AF_INET, v[0], &a.sin_addr); a.sin_port = htons(atoi(v[1]));
  ok = connect(s, (struct sockaddr *)&a, sizeof a);
  if (ok < 0) pam_syslog(h, LOG_ERR, "connect: %m");
  close(s);
  return ok < 0 ? PAM_AUTHINFO_UNAVAIL : PAM_SUCCESS;
}
int pam_sm_setcred(pam_handle_t *h, int f, int c, const char **v) { return PAM_SUCCESS; }
