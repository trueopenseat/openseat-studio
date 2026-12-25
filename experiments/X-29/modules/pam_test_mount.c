/* Test module: makes a system call outside @system-service. */
#include <security/pam_modules.h>
#include <sys/mount.h>
int pam_sm_authenticate(pam_handle_t *h, int f, int c, const char **v) {
  mount("none", "/nonexistent", "tmpfs", 0, "");
  return PAM_SUCCESS;
}
int pam_sm_setcred(pam_handle_t *h, int f, int c, const char **v) { return PAM_SUCCESS; }
