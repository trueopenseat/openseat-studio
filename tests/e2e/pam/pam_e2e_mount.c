/* A module that makes a system call outside of @system-service. */
#include <security/pam_modules.h>
#include <sys/mount.h>

int pam_sm_authenticate(pam_handle_t *h, int flags, int argc, const char **argv)
{
	mount("none", "/nonexistent", "tmpfs", 0, "");
	return PAM_SUCCESS;
}

int pam_sm_setcred(pam_handle_t *h, int flags, int argc, const char **argv)
{
	return PAM_SUCCESS;
}
