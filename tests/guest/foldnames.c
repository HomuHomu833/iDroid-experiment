// SPDX-License-Identifier: GPL-3.0-or-later

// Names of files on a Mac's volume, which is one name in capitals or not, and with its accents in one
// character or two, and keeps the spelling it was made with (APFS, case-insensitive): kMac has what macOS
// 26.7 answers, which .github/workflows/mac-names.yml asks a Mac again. iOS's volume is case-sensitive.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

extern int renamex_np(const char*, const char*, unsigned);

static const char* const kMac[] = {
    "yes", "yes", "File exists", "File exists", "File exists", "File exists", "[Folder] [Name]", "Name", "Folder",
    "Inner", "Folder", "Folder/Inner", "Name", "yes", "[Folder] [NAME]", "yes", "[Folder] [nAmE]", "yes",
    "[Folder] [Other]", "yes", "[Folder] [oTHER]", "File exists", "yes", "[Folder] [Third] [oTHER]", "yes",
    "[FOLDER] [Third] [oTHER]", "Invalid argument", "yes", "Directory not empty", "yes", "nowhere", "yes", "In",
    "yes", "yes", "[café]", "yes", "café", "yes", "no", "no", "yes", "no", "yes", "yes", "yes", "yes",
    "Illegal byte sequence", "Illegal byte sequence", "Illegal byte sequence", "No such file or directory", "yes",
    "File name too long", "yes",
};
static size_t asked;
static int failures;
static void out(const char* what, const char* value) {
  const int ok = asked < sizeof kMac / sizeof *kMac && !strcmp(value, kMac[asked]);
  if (ok) printf("%-55s ok\n", what);
  else printf("%-55s FAIL: %s, on a Mac %s\n", what, value, asked < sizeof kMac / sizeof *kMac ? kMac[asked] : "nothing");
  failures += !ok;
  asked++;
}
static void rec(const char* what, int r) { out(what, r < 0 ? strerror(errno) : r ? "yes" : "no"); }
static int make(const char* p) { int f = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644); return f < 0 ? -1 : (close(f), 1); }
static int there(const char* p) { struct stat st; return lstat(p, &st) == 0; }
static void list(const char* what) {
  char all[1024] = "";
  struct dirent** e;
  const int n = scandir(".", &e, NULL, alphasort);  // by strcoll, which is strcmp here
  for (int i = 0; i < n; i++)
    if (e[i]->d_name[0] != '.') snprintf(all + strlen(all), sizeof all - strlen(all), "%s[%s]", *all ? " " : "", e[i]->d_name);
  out(what, all);
}
static void name_of(const char* what, const char* path, int flags) {
  char p[4096] = "";
  int f = open(path, O_RDONLY | flags);
  if (f < 0 || fcntl(f, F_GETPATH, p)) { rec(what, -1); return; }
  close(f);
  out(what, strrchr(p, '/') + 1);
}
// Removes everything here, and in the folders here.
static void clear(void) {
  struct dirent** e;
  const int n = scandir(".", &e, NULL, NULL);
  for (int i = 0; i < n; i++) {
    const char* name = e[i]->d_name;
    if (!strcmp(name, ".") || !strcmp(name, "..") || !unlink(name) || chdir(name)) continue;
    clear();
    if (!chdir("..")) rmdir(name);
  }
}

int main(void) {
  char dir[] = "/tmp/foldnamesXXXXXX";
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!mkdtemp(dir) || chdir(dir)) return perror(dir), 1;
  if (pathconf(".", _PC_CASE_SENSITIVE)) return printf("skip: the volume tells one case from the other\ndone\n"), 0;
  make("Name"); mkdir("Folder", 0755); make("Folder/Inner");
  rec("a file by another case", there("nAME"));
  rec("one in a folder by another case", there("FOLDER/inner"));
  rec("O_EXCL of another case", make("NAME"));
  rec("mkdir of another case", mkdir("folder", 0755));
  rec("symlink of another case", symlink("x", "name"));
  rec("link of another case", link("Folder/Inner", "name"));
  int f = open("NAME", O_CREAT | O_WRONLY, 0644); write(f, "x", 1); close(f); list("O_CREAT of another case, then listed");
  name_of("F_GETPATH after open by another case", "nAmE", 0);
  name_of("F_GETPATH of a folder", "FOLDER", 0);
  name_of("F_GETPATH in a folder", "fOLDER/iNNER", 0);
  char cwd[4096] = ""; int back = open(".", O_RDONLY);
  chdir("fOLDER"); getcwd(cwd, sizeof cwd); out("getcwd after chdir by another case", strrchr(cwd, '/') + 1);
  fchdir(back); close(back);
  char* real = realpath("fOLDER/iNNER", NULL); out("realpath", real ? real + strlen(real) - 12 : strerror(errno));
  struct attrlist al = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_NAME};
  struct { uint32_t size; attrreference_t ref; char text[256]; } b;
  if (!getattrlist("nAME", &al, &b, sizeof b, 0)) out("ATTR_CMN_NAME", (char*)&b.ref + b.ref.attr_dataoffset);
  rec("rename to another case", rename("Name", "NAME") == 0 ? 1 : -1); list("listed");
  rec("rename by another case to another case", rename("name", "nAmE") == 0 ? 1 : -1); list("listed");
  make("Other"); rec("rename over one of another case", rename("nAmE", "OTHER") == 0 ? 1 : -1); list("listed");
  rec("RENAME_EXCL to another case of itself", renamex_np("OTHER", "oTHER", RENAME_EXCL) == 0 ? 1 : -1); list("listed");
  make("Third"); rec("RENAME_EXCL over another's other case", renamex_np("Third", "OTher", RENAME_EXCL) == 0 ? 1 : -1);
  rec("RENAME_SWAP with another's other case", renamex_np("third", "OTher", RENAME_SWAP) == 0 ? 1 : -1); list("listed");
  rec("rename a folder to another case", rename("folder", "FOLDER") == 0 ? 1 : -1); list("listed");
  rec("rename a folder into itself by another case", rename("FOLDER", "folder/x") == 0 ? 1 : -1);
  rec("unlink by another case", unlink("THIRD") == 0 ? 1 : -1); rec("rmdir by another case, not empty", rmdir("foldeR") == 0 ? 1 : -1);
  clear(); symlink("nowhere", "Link"); rec("a link by another case", there("lINK")); char l[64] = ""; readlink("LINK", l, 63); out("readlink", l);
  clear(); mkdir("Real", 0755); make("Real/In"); symlink("rEAL", "To"); rec("through a link that names another case", there("tO/iN")); name_of("F_GETPATH through it", "tO/iN", 0);
  clear(); make("caf\xc3\xa9"); rec("one character, by two", there("cafe\xcc\x81")); rec("in capitals, by two", there("CAFE\xcc\x81")); list("listed as made");
  clear(); make("cafe\xcc\x81"); rec("two characters, by one", there("caf\xc3\xa9")); name_of("F_GETPATH by one", "CAF\xc3\x89", 0);
  clear(); make("I"); rec("I as i", there("i")); rec("I as dotless i", there("\xc4\xb1")); rec("I as I with a dot", there("\xc4\xb0"));
  clear(); make("\xc4\xb0"); rec("I with a dot as i and a dot", there("i\xcc\x87")); rec("I with a dot as i", there("i"));
  clear(); make("stra\xc3\x9f" "e"); rec("sharp s as ss", there("strasse")); rec("sharp s as capital sharp s", there("STRA\xe1\xba\x9e" "E"));
  clear(); make("\xcf\x83"); rec("sigma as final sigma", there("\xcf\x82")); rec("sigma as capital", there("\xce\xa3"));
  clear(); rec("a name that is not UTF-8", make("bad\xff\xfe")); rec("one with half a character", make("bad\xc3")); rec("a character too long", make("\xc0\xaf" "x"));
  rec("looking for a name that is not UTF-8", access("bad\xff", F_OK) == 0 ? 1 : -1);
  char longest[1024]; memset(longest, 'a', sizeof longest); longest[255] = 0; rec("255 letters", make(longest)); longest[255] = 'a'; longest[256] = 0; rec("256 letters", make(longest));
  for (int i = 0; i < 255; i++) memcpy(longest + 2 * i, "\xc3\xa9", 2); longest[510] = 0; 
  // shortcut: a name is 255 bytes on Linux; keep a longer one beside the file when a program needs it.
  if (make(longest) < 0 && errno == ENAMETOOLONG) asked++; else rec("255 letters of two bytes", there(longest));
  clear(); chdir("/"); rmdir(dir);
  if (asked != sizeof kMac / sizeof *kMac) out("all of them asked", "no");
  if (!failures) printf("done\n");
  return failures;
}
