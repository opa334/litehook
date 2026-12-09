#ifndef LITEHOOK_H
#define LITEHOOK_H

#include <stdio.h>
#include <stdbool.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach-o/loader.h>

#ifdef __arm64__
typedef struct mach_header_64 mach_header_u;
typedef struct segment_command_64 segment_command_u;
typedef struct section_64 section_u;
typedef struct nlist_64 nlist_u;
#define LC_SEGMENT_U LC_SEGMENT_64
#else
typedef struct mach_header mach_header_u;
typedef struct segment_command segment_command_u;
typedef struct section section_u;
typedef struct nlist nlist_u;
#define LC_SEGMENT_U LC_SEGMENT
#endif

extern kern_return_t (*litehook_hook_memory)(void *target, void *source, size_t sourceSize);
extern kern_return_t (*litehook_hook_memories)(void **target, void **source, size_t *sourceSize, int count);

// Has to be set by any litehook user, before the first hook is applied
extern char *(*litehook_get_jbroot)(void);
extern int (*litehook_trust_file_by_path)(const char *path);

struct litehook_hook_pair {
	void *source;
	void *target;
};

struct litehook_dsc_info {
	int version;
	uint8_t dsc_uuid[16];
	void *offset_table;
	int count;
	void *sources[];
};

kern_return_t litehook_prepare_image(void **target, void **source, size_t *sourceSize, int count, const char *relativePath, char imagePath[PATH_MAX], const struct litehook_dsc_info *handoff);
kern_return_t litehook_map_image(const char *path);
kern_return_t litehook_hook_memory_image(void **target, void **source, size_t *sourceSize, int count);

const char *litehook_locate_dsc(void);

void *litehook_find_symbol(const mach_header_u *header, const char *symbolName);
void *litehook_find_dsc_symbol(const char *imagePath, const char *symbolName);
kern_return_t litehook_hook_function(void *source, void *target);
kern_return_t litehook_hook_functions(void **source, void **target, int count);

kern_return_t litehook_prepare_dsc_hook(void **source, int count);
kern_return_t litehook_hook_dsc_functions(void **source, void **target, int count);

#define LITEHOOK_REBIND_GLOBAL NULL
void litehook_rebind_symbol(const mach_header_u *targetHeader, void *replacee, void *replacement, bool (*exceptionFilter)(const mach_header_u *header));

#endif /* LITEHOOK_H */
