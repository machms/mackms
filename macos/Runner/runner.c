// Isolated CPython bootstrap. No interpreter, script, or package search path
// is taken from the client or from the calling shell.
#include <CommonCrypto/CommonDigest.h>
#include <Python.h>
#include <libgen.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <pthread.h>
#include <sandbox.h>
#include <sys/resource.h>
#include <unistd.h>

static int limit(int kind, rlim_t n) {
  struct rlimit r = {n, n};
  return setrlimit(kind, &r);
}

static int verify(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return 0;
  CC_SHA256_CTX ctx;
  unsigned char buf[8192], digest[CC_SHA256_DIGEST_LENGTH];
  char result[65];
  CC_SHA256_Init(&ctx);
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)))
    CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
  int ok = !ferror(f);
  fclose(f);
  CC_SHA256_Final(digest, &ctx);
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
    sprintf(result + 2 * i, "%02x", digest[i]);
  return ok && strcmp(result, KMS_LIBRARY_HASH) == 0;
}

static int addpath(PyConfig *config, const char *path) {
  wchar_t *w = Py_DecodeLocale(path, NULL);
  if (!w)
    return 1;
  PyStatus status = PyWideStringList_Append(&config->module_search_paths, w);
  PyMem_RawFree(w);
  return PyStatus_Exception(status);
}
// Darwin does not enforce a useful RLIMIT_AS for arm64 processes.
static void *watch_memory(void *unused) {
  while (1) {
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t n = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info,
                  &n) != KERN_SUCCESS ||
        info.resident_size > 192ULL * 1024 * 1024)
      _exit(8);
    usleep(10000);
  }
}

int main(void) {
  char exe[PATH_MAX], real[PATH_MAX], zip[PATH_MAX], modules[PATH_MAX];
  uint32_t len = sizeof(exe);
  if (_NSGetExecutablePath(exe, &len) || !realpath(exe, real))
    return 1;
  const char *dir = dirname(real);
  int ziplen = snprintf(zip, sizeof(zip), "%s/../Resources/python.zip", dir);
  int modlen = snprintf(modules, sizeof(modules), "%s/../Frameworks", dir);
  if (ziplen < 0 || ziplen >= PATH_MAX || modlen < 0 || modlen >= PATH_MAX ||
      !verify(zip))
    return 2;
  if (chdir("/") || limit(RLIMIT_CORE, 0) || limit(RLIMIT_CPU, 30) ||
      limit(RLIMIT_NOFILE, 32))
    return 3;
  pthread_t sentinel;
  if (pthread_create(&sentinel, NULL, watch_memory, NULL))
    return 3;
  PyConfig c;
  PyConfig_InitIsolatedConfig(&c);
  c.site_import = 0;
  c.write_bytecode = 0;
  c.module_search_paths_set = 1;
  c.install_signal_handlers = 0;
  c.buffered_stdio = 0;
  if (addpath(&c, zip) || addpath(&c, modules) ||
      PyStatus_Exception(Py_InitializeFromConfig(&c)))
    return 4;
  PyConfig_Clear(&c);
  if (PyRun_SimpleString("import kms_runner\nrun = kms_runner.prepare()") != 0)
    return 5;
  // Load all allowed library modules first. Fail closed if the process
  // cannot be restricted. Only the inherited IPC pipes are needed now.
  char *error = NULL;
  if (sandbox_init("(version 1)(deny default (with no-log))", 0, &error))
    return 6;
  return PyRun_SimpleString("run()") == 0 ? 0 : 7;
}
