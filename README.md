# Security audit: rvaiya/warpd

Date: 2026-11-29 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 43 issue(s): 34 critical, 9 high.

## Findings

### 1. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `src/platform/linux/X/X.c` line 110

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
system("xclip -o|xclip -selection CLIPBOARD");
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 2. [HIGH] Use-after-free pattern

**CWE-416** | `src/platform/linux/wayland/surface.c` line 60

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(sfc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 3. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/platform/linux/wayland/surface.c` line 70

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct surface *sfc = calloc(1, sizeof (struct surface));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 4. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/filemon.c` line 14

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(dir, path);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 5. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/platform/windows/filemon.c` line 77

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct mon_thread_args *args = malloc(sizeof(struct mon_thread_args));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 6. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/linux/X/input.c` line 173

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(s + n, name ? name : "UNDEFINED");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 7. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/platform/linux/X/input.c` line 39

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
mask.mask = calloc(mask.mask_len, sizeof(char));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 8. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/linux/wayland/screen.c` line 163

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(shm_path, "/warpd_%d", shm_num++);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 9. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 268

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(name, "UNKNOWN");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 10. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 274

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(shifted_name, "UNKNOWN");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 11. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 277

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case '\033': strcpy(name, "esc"); break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 12. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 278

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case '\x08': strcpy(name, "backspace"); break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 13. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 279

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case '\x0d': strcpy(name, "enter"); break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 14. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 280

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case '\x20': strcpy(name, "space"); break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 15. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 288

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(keymap[0x6E], "decimal"); //Avoid conflict with "." (0xBE)
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 16. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/windows/windows.c` line 289

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(shifted_keymap[0x6E], "decimal"); //Avoid conflict with "." (0xBE)
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 17. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/platform/windows/windows.c` line 261

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *name = malloc(64);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 18. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/platform/windows/windows.c` line 262

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *shifted_name = malloc(64);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 19. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/input.c` line 84

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(s + n, name ? name : "UNDEFINED");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 20. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/hint.c` line 166

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(last_selected_hint, buf);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 21. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/windows/stubs.c` line 8

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path, "%s\\warpd\\%s", getenv("APPDATA"), file);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 22. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/windows/main.c` line 103

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(nic.szTip, "warpd");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 23. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/windows/main.c` line 166

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(config_dir, "%s\\warpd", getenv("APPDATA"));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 24. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/windows/main.c` line 167

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(config_path, "%s\\warpd.conf", config_dir);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 25. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/linux/X/hint.c` line 47

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(cached_name, name);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 26. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/config.c` line 180

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(ent->key, key);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 27. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/config.c` line 181

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(ent->value, val);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 28. [HIGH] Use-after-free pattern

**CWE-416** | `src/config.c` line 185

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ent);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 29. [HIGH] Use-after-free pattern

**CWE-416** | `src/config.c` line 225

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 30. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/config.c` line 175

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ent = malloc(sizeof(struct config_entry));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 31. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 27

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path, "%s/warpd", getenv("XDG_DATA_DIR"));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 32. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 30

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path, "%s/.local", getenv("HOME"));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 33. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 32

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, "/share");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 34. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 34

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, "/warpd");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 35. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 38

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, "/");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 36. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 39

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, file);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 37. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 49

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path, "%s/warpd", getenv("XDG_CONFIG_HOME"));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 38. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 52

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path, "%s/.config", getenv("HOME"));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 39. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 54

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, "/warpd");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 40. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 58

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, "/");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 41. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 59

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(path, file);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 42. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/warpd.c` line 70

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(path, "/tmp/warpd_%d.lock", getuid());
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 43. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/platform/linux/X/screen.c` line 86

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(box->color, color);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---
