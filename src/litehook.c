#include "litehook.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <string.h>
#include <sys/fcntl.h>
#include <mach/mach.h>
#include <mach/arm/kern_return.h>
#include <mach/port.h>
#include <mach/vm_prot.h>
#include <mach/vm_param.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld_images.h>
#include <sys/syslimits.h>
#include <dispatch/dispatch.h>
#include <dyld_cache_format.h>
#include <ptrauth.h>
#include <sys/mman.h>
#include <sys/unistd.h>
#include <CommonCrypto/CommonDigest.h>
#include <mach-o/loader.h>
#include <CodeDirectory.h>
#include <CSBlob.h>
#include <Host.h>
#include <BufferedStream.h>

#if __arm64__
#define _COMM_PAGE_START_ADDRESS (0x0000000FFFFFC000ULL)
#define _COMM_PAGE_TPRO_WRITE_ENABLE (_COMM_PAGE_START_ADDRESS + 0x0D0)
#define _COMM_PAGE_TPRO_WRITE_DISABLE (_COMM_PAGE_START_ADDRESS + 0x0D8)

static bool os_tpro_is_supported(void)
{
	if (*(uint64_t*)_COMM_PAGE_TPRO_WRITE_ENABLE) {
		return true;
	}
	return false;
}

__attribute__((naked)) bool os_thread_self_tpro_is_writeable(void)
{
	__asm__ __volatile__ (
		"mrs             x0, s3_6_c15_c1_5\n"
		"ubfx            x0, x0, #0x24, #1;\n"
		"ret\n"
	);
}

void os_thread_self_restrict_tpro_to_rw(void)
{
	__asm__ __volatile__ (
		"mov x0, %0\n"
		"ldr x0, [x0]\n"
		"msr s3_6_c15_c1_5, x0\n"
		"isb sy\n"
		:: "r" (_COMM_PAGE_TPRO_WRITE_ENABLE)
		: "memory", "x0"
	);
	return;
}

void os_thread_self_restrict_tpro_to_ro(void)
{
	__asm__ __volatile__ (
		"mov x0, %0\n"
		"ldr x0, [x0]\n"
		"msr s3_6_c15_c1_5, x0\n"
		"isb sy\n"
		:: "r" (_COMM_PAGE_TPRO_WRITE_DISABLE)
		: "memory", "x0"
	);
	return;
}
#endif

size_t _lth_fstrlen(FILE *f)
{
	size_t sz = 0;
	uint32_t prev = ftell(f);
	while (true) {
		char c = 0;
		if (fread(&c, sizeof(c), 1, f) != 1) break;
		if (c == 0) break;
		sz++;
	}
	fseek(f, prev, SEEK_SET);
	return sz;
}

uint32_t _lth_arm64_gen_movk(uint8_t x, uint16_t val, uint16_t lsl)
{
	uint32_t base = 0b11110010100000000000000000000000;

	uint32_t hw = 0;
	if (lsl == 16) {
		hw = 0b01 << 21;
	}
	else if (lsl == 32) {
		hw = 0b10 << 21;
	}
	else if (lsl == 48) {
		hw = 0b11 << 21;
	}

	uint32_t imm16 = (uint32_t)val << 5;
	uint32_t rd = x & 0x1F;

	return base | hw | imm16 | rd;
}

uint32_t _lth_arm64_gen_br(uint8_t x)
{
	uint32_t base = 0b11010110000111110000000000000000;
	uint32_t rn = ((uint32_t)x & 0x1F) << 5;
	return base | rn;
}

uint32_t _lth_arm64_gen_adrp(uint8_t rd, uintptr_t pc, uintptr_t target)
{
	uint32_t base = 0b10010000000000000000000000000000;

	int64_t pages = (int64_t)(target >> 12) - (int64_t)(pc >> 12);
	if (pages < -(1LL << 20) || pages >= (1LL << 20)) {
		return 0;
	}
	uint32_t imm = (uint32_t)pages & 0x1FFFFF;
	uint32_t immlo = (imm & 0x3) << 29;
	uint32_t immhi = (imm >> 2) << 5;
	uint32_t destination = rd & 0x1F;
	return base | immlo | immhi | destination;
}

uint32_t _lth_arm64_gen_add(uint8_t rd, uint8_t rn, uint16_t immediate)
{
	uint32_t base = 0b10010001000000000000000000000000;

	if (immediate > 0xFFF) {
		return 0;
	}
	uint32_t imm12 = (uint32_t)immediate << 10;
	uint32_t source = ((uint32_t)rn & 0x1F) << 5;
	uint32_t destination = rd & 0x1F;
	return base | imm12 | source | destination;
}

uint32_t _lth_arm64_gen_ldr(uint8_t rt, uint8_t rn, uint16_t offset)
{
	uint32_t base = 0b11111001010000000000000000000000;

	if ((offset & 7) || offset > 0x7FF8) {
		return 0;
	}
	uint32_t imm12 = (uint32_t)(offset >> 3) << 10;
	uint32_t addressRegister = ((uint32_t)rn & 0x1F) << 5;
	uint32_t destination = rt & 0x1F;
	return base | imm12 | addressRegister | destination;
}

uint32_t _lth_arm64_gen_braa(uint8_t rn, uint8_t rm)
{
	uint32_t base = 0b11010111000111110000100000000000;
	uint32_t target = ((uint32_t)rn & 0x1F) << 5;
	uint32_t modifier = rm & 0x1F;
	return base | target | modifier;
}

__attribute__((noinline, naked)) volatile kern_return_t litehook_vm_protect(mach_port_name_t target, mach_vm_address_t address, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection)
{
#ifdef __arm64__
	__asm("mov x16, #-14");
	__asm("svc 0x80");
	__asm("ret");
#else
	// broken....
	__asm("mov r12, #-14");
	__asm("svc 0x80");
	__asm("bx lr");
#endif
}

kern_return_t litehook_unprotect(vm_address_t addr, vm_size_t size)
{
	return litehook_vm_protect(mach_task_self(), addr, size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
}

kern_return_t litehook_protect(vm_address_t addr, vm_size_t size)
{
	return litehook_vm_protect(mach_task_self(), addr, size, false, VM_PROT_READ | VM_PROT_EXECUTE);
}

// Simple memcpy reimplementation since we can't have any external dependencies during critical section
static void litehook_memcpy(void *target, void *source, size_t size)
{
	uint8_t *targetBytes = target;
	uint8_t *sourceBytes = source;
	for (size_t i = 0; i < size; i++) {
		targetBytes[i] = sourceBytes[i];
	}
}

char *(*litehook_get_jbroot)(void) = NULL;
int (*litehook_trust_file_by_path)(const char *path) = NULL;

struct litehook_image_range {
	vm_address_t target;
	size_t size;
	size_t fileOffset;
};


struct _litehook_macho {
	uint8_t *image;
	size_t imageSize;
	size_t codeOffset;
	size_t signatureOffset;
	size_t signatureSize;
	size_t codeDirectorySize;
	size_t codeSlots;
};

typedef struct {
	const mach_header_u *sourceHeader;
	void *replacee;
	void *replacement;
	bool (*exceptionFilter)(const mach_header_u *header);
} global_rebind;

enum {
	_LTH_NOTE_MAX_SIZE = 4096,
	_LTH_DSC_PREPARED = 1u << 0,
	_LTH_DSC_INSTALLED = 1u << 1,
};

static uint8_t _lth_dsc_installed;

static kern_return_t _litehook_image_path(const char *relativePath, char path[PATH_MAX])
{
	const char *jbroot = litehook_get_jbroot ? litehook_get_jbroot() : "";
	if (!jbroot || !relativePath || relativePath[0] == '/') return KERN_INVALID_ARGUMENT;
	int length = snprintf(path, PATH_MAX, "%s/%s", jbroot, relativePath);
	return length >= 0 && length < PATH_MAX ? KERN_SUCCESS : KERN_INVALID_ARGUMENT;
}

static kern_return_t litehook_image_ranges(void **target, size_t *sourceSize, int count,
	struct litehook_image_range **rangesOut, size_t *rangeCountOut, size_t *mapSizeOut)
{
	*rangesOut = NULL;
	*rangeCountOut = 0;
	*mapSizeOut = 0;
	if (count < 0 || (count > 0 && (!target || !sourceSize))) return KERN_INVALID_ARGUMENT;
	if (count == 0) return KERN_SUCCESS;
	struct litehook_image_range *ranges = calloc((size_t)count, sizeof(*ranges));
	if (!ranges) return KERN_RESOURCE_SHORTAGE;

	size_t rangeCount = 0;
	for (int i = 0; i < count; i++) {
		if (sourceSize[i] == 0) continue;
		vm_address_t start = (vm_address_t)target[i];
		if (!target[i] || sourceSize[i] > UINTPTR_MAX - start ||
			start + sourceSize[i] > UINTPTR_MAX - (vm_page_size - 1)) {
			free(ranges);
			return KERN_INVALID_ARGUMENT;
		}
		vm_address_t pageStart = trunc_page(start);
		vm_address_t pageEnd = round_page(start + sourceSize[i]);
		size_t j = rangeCount++;
		while (j > 0 && ranges[j - 1].target > pageStart) {
			ranges[j] = ranges[j - 1];
			j--;
		}
		ranges[j] = (struct litehook_image_range){ .target = pageStart, .size = pageEnd - pageStart };
	}

	size_t mergedCount = 0;
	for (size_t i = 0; i < rangeCount; i++) {
		if (mergedCount > 0) {
			struct litehook_image_range *previous = &ranges[mergedCount - 1];
			vm_address_t previousEnd = previous->target + previous->size;
			if (ranges[i].target <= previousEnd) {
				vm_address_t end = ranges[i].target + ranges[i].size;
				if (end > previousEnd) previous->size = end - previous->target;
				continue;
			}
		}
		ranges[mergedCount++] = ranges[i];
	}
	for (size_t i = 0; i < mergedCount; i++) {
		if (ranges[i].size > SIZE_MAX - *mapSizeOut) {
			free(ranges);
			return KERN_INVALID_ARGUMENT;
		}
		ranges[i].fileOffset = *mapSizeOut;
		*mapSizeOut += ranges[i].size;
	}
	*rangesOut = ranges;
	*rangeCountOut = mergedCount;
	return KERN_SUCCESS;
}

static void litehook_image_copy_patches(uint8_t *image, struct litehook_image_range *ranges,
	size_t rangeCount, void **target, void **source, size_t *sourceSize, int count)
{
	for (size_t i = 0; i < rangeCount; i++) {
		litehook_memcpy(image + ranges[i].fileOffset, (void *)ranges[i].target, ranges[i].size);
	}
	for (int i = 0; i < count; i++) {
		if (sourceSize[i] == 0) continue;
		for (size_t j = 0; j < rangeCount; j++) {
			vm_address_t address = (vm_address_t)target[i];
			if (address >= ranges[j].target && address - ranges[j].target < ranges[j].size) {
				litehook_memcpy(image + ranges[j].fileOffset + (address - ranges[j].target), source[i], sourceSize[i]);
				break;
			}
		}
	}
}

static const char _litehook_macho_identifier[] = "com.dopamine.litehook";

static kern_return_t _litehook_prepare_macho(size_t mapSize, size_t rangeCount, size_t handoffSize, struct _litehook_macho *machoOut)
{
	*machoOut = (struct _litehook_macho){0};
	vm_size_t pageSize = vm_page_size;
	if (handoffSize > _LTH_NOTE_MAX_SIZE ||
		rangeCount > _LTH_NOTE_MAX_SIZE / sizeof(struct litehook_image_range)) {
		return KERN_INVALID_ARGUMENT;
	}

	// Setting up the Mach-O header
	size_t headerSize = sizeof(struct mach_header_64) + 2 * sizeof(struct segment_command_64) + sizeof(struct linkedit_data_command) + sizeof(struct note_command) * (handoffSize ? 2 : 1);
	if (handoffSize > UINT32_MAX - headerSize - (pageSize - 1) ||
		rangeCount > (UINT32_MAX - headerSize - handoffSize - (pageSize - 1)) / sizeof(struct litehook_image_range)) {
		return KERN_INVALID_ARGUMENT;
	}
	size_t rangesSize = rangeCount * sizeof(struct litehook_image_range);
	size_t codeOffset = round_page(headerSize + rangesSize + handoffSize);
	// CodeDirectory offsets and lengths are 32-bit.
	if (mapSize > UINT32_MAX - codeOffset) {
		return KERN_INVALID_ARGUMENT;
	}
	size_t signatureOffset = codeOffset + mapSize;

	size_t codeSlots = signatureOffset / pageSize;
	size_t codeDirectorySize = sizeof(CS_CodeDirectory) + sizeof(_litehook_macho_identifier) + (codeSlots * CC_SHA256_DIGEST_LENGTH);

	size_t superBlobHeaderSize = sizeof(CS_SuperBlob) + sizeof(CS_BlobIndex);
	size_t signatureSize = ((superBlobHeaderSize + codeDirectorySize) + 15) & ~15;

	size_t imageSize = signatureOffset + signatureSize;
	uint8_t *image = calloc(1, imageSize);
	if (!image) {
		return KERN_RESOURCE_SHORTAGE;
	}

	struct mach_header_64 *header = (struct mach_header_64 *)image;
	header->magic = MH_MAGIC_64;
	header->cputype = CPU_TYPE_ARM64;
#ifdef __arm64e__
	header->cpusubtype = CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_ARM64E_ABI_V2;
#else
	header->cpusubtype = CPU_SUBTYPE_ARM64_ALL;
#endif
	header->filetype = MH_DYLIB;
	header->ncmds = handoffSize ? 5 : 4;
	header->sizeofcmds = headerSize - sizeof(struct mach_header_64);

	struct segment_command_64 *textSegment = (struct segment_command_64 *)&header[1];
	textSegment->cmd = LC_SEGMENT_64;
	textSegment->cmdsize = sizeof(struct segment_command_64);
	strcpy(textSegment->segname, "__TEXT");
	textSegment->vmaddr = 0;
	textSegment->vmsize = signatureOffset;
	textSegment->fileoff = 0;
	textSegment->filesize = signatureOffset;
	textSegment->maxprot = VM_PROT_READ | VM_PROT_EXECUTE;
	textSegment->initprot = VM_PROT_READ | VM_PROT_EXECUTE;
	textSegment->nsects = 0;

	struct segment_command_64 *linkeditSegment = &textSegment[1];
	linkeditSegment->cmd = LC_SEGMENT_64;
	linkeditSegment->cmdsize = sizeof(*linkeditSegment);
	strcpy(linkeditSegment->segname, "__LINKEDIT");
	linkeditSegment->vmaddr = signatureOffset;
	linkeditSegment->vmsize = round_page(signatureSize);
	linkeditSegment->fileoff = signatureOffset;
	linkeditSegment->filesize = signatureSize;
	linkeditSegment->maxprot = VM_PROT_READ;
	linkeditSegment->initprot = VM_PROT_READ;

	struct linkedit_data_command *codeSignatureCommand = (struct linkedit_data_command *)&linkeditSegment[1];
	codeSignatureCommand->cmd = LC_CODE_SIGNATURE;
	codeSignatureCommand->cmdsize = sizeof(struct linkedit_data_command);
	codeSignatureCommand->dataoff = signatureOffset;
	codeSignatureCommand->datasize = signatureSize;

	struct note_command *note = (struct note_command *)&codeSignatureCommand[1];
	note->cmd = LC_NOTE;
	note->cmdsize = sizeof(*note);
	strcpy(note->data_owner, "litehook");
	note->offset = headerSize;
	note->size = rangesSize;
	if (handoffSize) {
		struct note_command *dscNote = &note[1];
		dscNote->cmd = LC_NOTE;
		dscNote->cmdsize = sizeof(*dscNote);
		strcpy(dscNote->data_owner, "litehook.dsc");
		dscNote->offset = headerSize + rangesSize;
		dscNote->size = handoffSize;
	}

	*machoOut = (struct _litehook_macho){
		.image = image,
		.imageSize = imageSize,
		.codeOffset = codeOffset,
		.signatureOffset = signatureOffset,
		.signatureSize = signatureSize,
		.codeDirectorySize = codeDirectorySize,
		.codeSlots = codeSlots,
	};
	return KERN_SUCCESS;
}

static kern_return_t _litehook_sign_macho(const struct _litehook_macho *prepared)
{
	uint8_t *image = prepared->image;
	size_t signatureOffset = prepared->signatureOffset;
	size_t signatureSize = prepared->signatureSize;
	size_t codeDirectorySize = prepared->codeDirectorySize;
	size_t codeSlots = prepared->codeSlots;
	size_t superBlobHeaderSize = sizeof(CS_SuperBlob) + sizeof(CS_BlobIndex);
	vm_size_t pageSize = vm_page_size;

	uint8_t *superBlob = image + signatureOffset;
	uint32_t codeDirectoryOffset = superBlobHeaderSize;

	uint8_t pageSizeShift = 0;
	for (vm_size_t p = pageSize; p > 1; p >>= 1) pageSizeShift++;

	CS_CodeDirectory *codeDirectory = (CS_CodeDirectory *)(superBlob + codeDirectoryOffset);
	codeDirectory->magic = OSSwapHostToBigInt32(CSMAGIC_CODEDIRECTORY);
	codeDirectory->length = OSSwapHostToBigInt32(codeDirectorySize);
	codeDirectory->version = OSSwapHostToBigInt32(0x20200);
	codeDirectory->hashOffset = OSSwapHostToBigInt32(sizeof(CS_CodeDirectory) + sizeof(_litehook_macho_identifier));
	codeDirectory->identOffset = OSSwapHostToBigInt32(sizeof(CS_CodeDirectory));
	codeDirectory->nSpecialSlots = OSSwapHostToBigInt32(0);
	codeDirectory->nCodeSlots = OSSwapHostToBigInt32(codeSlots);
	codeDirectory->codeLimit = OSSwapHostToBigInt32(signatureOffset);
	codeDirectory->hashSize = CC_SHA256_DIGEST_LENGTH;
	codeDirectory->hashType = CS_HASHTYPE_SHA256_256;
	codeDirectory->pageSize = pageSizeShift;
	memcpy((uint8_t *)codeDirectory + sizeof(CS_CodeDirectory), _litehook_macho_identifier, sizeof(_litehook_macho_identifier));

	CS_DecodedBlob *codeDirBlob = csd_blob_init(CSSLOT_CODEDIRECTORY, (CS_GenericBlob *)codeDirectory);
	CS_DecodedSuperBlob *decodedSignature = csd_superblob_init();
	MemoryStream *imageStream = buffered_stream_init_from_buffer(image, signatureOffset, 0);
	if (!codeDirBlob || !decodedSignature || !imageStream) {
		if (codeDirBlob) csd_blob_free(codeDirBlob);
		if (decodedSignature) csd_superblob_free(decodedSignature);
		if (imageStream) memory_stream_free(imageStream);
		return KERN_RESOURCE_SHORTAGE;
	}
	csd_code_directory_set_flags(codeDirBlob, 0x00000002);
	MachO *macho = macho_init(imageStream, (struct fat_arch_64){0});
	decodedSignature->magic = CSMAGIC_EMBEDDED_SIGNATURE;
	csd_superblob_append_blob(decodedSignature, codeDirBlob);
	CS_SuperBlob *encodedSignature = NULL;
	if (macho && csd_code_directory_update_code_slots(codeDirBlob, macho) == 0) {
		encodedSignature = csd_superblob_encode(decodedSignature);
	}
	if (macho) macho_free(macho);
	csd_superblob_free(decodedSignature);
	if (!encodedSignature || OSSwapBigToHostInt32(encodedSignature->length) > signatureSize) {
		free(encodedSignature);
		return KERN_FAILURE;
	}
	memset(superBlob, 0, signatureSize);
	memcpy(superBlob, encodedSignature, OSSwapBigToHostInt32(encodedSignature->length));
	free(encodedSignature);
	return KERN_SUCCESS;
}

kern_return_t litehook_prepare_image(void **target, void **source, size_t *sourceSize, int count, const char *relativePath, char imagePath[PATH_MAX], const struct litehook_dsc_info *handoff)
{
	imagePath[0] = '\0';
	if (count < 0 || (count > 0 && (!target || !source || !sourceSize))) return KERN_INVALID_ARGUMENT;
	if (count == 0) return KERN_SUCCESS;
	for (int i = 0; i < count; i++) {
		if (sourceSize[i] > 0 && !source[i]) {
			return KERN_INVALID_ARGUMENT;
		}
	}

	struct litehook_image_range *ranges = NULL;
	size_t rangeCount = 0, mapSize = 0;
	kern_return_t kr = litehook_image_ranges(target, sourceSize, count, &ranges, &rangeCount, &mapSize);
	if (kr != KERN_SUCCESS) {
		return kr;
	}
	if (rangeCount == 0) {
		free(ranges);
		return KERN_SUCCESS;
	}

	struct _litehook_macho prepared;
	size_t handoffSize = handoff ? sizeof(*handoff) + (size_t)handoff->count * sizeof(*handoff->sources) : 0;
	kr = _litehook_prepare_macho(mapSize, rangeCount, handoffSize, &prepared);
	if (kr != KERN_SUCCESS) {
		free(ranges);
		return kr;
	}
	uint8_t *image = prepared.image;
	size_t imageSize = prepared.imageSize;
	for (size_t i = 0; i < rangeCount; i++) {
		ranges[i].fileOffset += prepared.codeOffset;
	}
	struct mach_header_64 *header = (struct mach_header_64 *)image;
	size_t metadataOffset = sizeof(*header) + header->sizeofcmds;
	memcpy(image + metadataOffset, ranges, rangeCount * sizeof(*ranges));
	if (handoff) {
		memcpy(image + metadataOffset + rangeCount * sizeof(*ranges), handoff, handoffSize);
	}
	litehook_image_copy_patches(image, ranges, rangeCount, target, source, sourceSize, count);

	kr = _litehook_sign_macho(&prepared);
	if (kr != KERN_SUCCESS) {
		free(image);
		free(ranges);
		return kr;
	}

	char destination[PATH_MAX] = {0};
	char directory[PATH_MAX];
	kr = _litehook_image_path("tmp", directory);
	if (kr == KERN_SUCCESS && mkdir(directory, 0755) != 0 && errno != EEXIST) kr = KERN_FAILURE;
	if (kr == KERN_SUCCESS && relativePath) kr = _litehook_image_path(relativePath, destination);
	if (kr == KERN_SUCCESS) kr = _litehook_image_path("tmp/litehook.XXXXXX", imagePath);
	if (kr != KERN_SUCCESS) {
		free(image);
		free(ranges);
		imagePath[0] = '\0';
		return kr;
	}

	int fd = mkstemp(imagePath);
	if (fd < 0) {
		free(image);
		free(ranges);
		return KERN_FAILURE;
	}
	if (fchmod(fd, 0755) == -1) {
		free(image);
		free(ranges);
		close(fd);
		unlink(imagePath);
		return KERN_FAILURE;
	}

	kr = KERN_SUCCESS;
	ssize_t bytesWritten = pwrite(fd, image, imageSize, 0);
	if (bytesWritten != (ssize_t)imageSize) {
		kr = KERN_FAILURE;
	}

	free(image);

	if (close(fd) != 0) kr = KERN_FAILURE;
	free(ranges);
	if (kr == KERN_SUCCESS && relativePath) {
		if (rename(imagePath, destination) != 0) kr = KERN_FAILURE;
		else strcpy(imagePath, destination);
	}
	if (kr != KERN_SUCCESS) {
		unlink(imagePath);
		imagePath[0] = '\0';
	}
	return kr;
}

static kern_return_t _litehook_read_note(int fd, const char *owner, void **dataOut, size_t *sizeOut, size_t *codeOffsetOut)
{
	*dataOut = NULL;
	*sizeOut = 0;
	kern_return_t kr = KERN_INVALID_ARGUMENT;
	struct stat st;
	struct mach_header_64 header;
	uint8_t *commands = NULL;

	void *data = NULL;
	uint64_t metadataEnd = 0;
	if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(header) ||
		pread(fd, &header, sizeof(header), 0) != sizeof(header)) {
		goto out;
	}
	if (!header.ncmds || header.magic != MH_MAGIC_64 || header.cputype != CPU_TYPE_ARM64 || header.filetype != MH_DYLIB ||
		header.sizeofcmds > (uint64_t)st.st_size - sizeof(header) ||
		header.ncmds > header.sizeofcmds / sizeof(struct load_command)) {
		goto out;
	}

	commands = malloc(header.sizeofcmds);
	if (!commands) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}
	if (pread(fd, commands, header.sizeofcmds, sizeof(header)) != header.sizeofcmds) {
		goto out;
	}

	struct note_command note = {0};
	bool foundNote = false;
	size_t cursor = 0;
	for (uint32_t i = 0; i < header.ncmds; i++) {
		if (header.sizeofcmds - cursor < sizeof(struct load_command)) {
			goto out;
		}
		struct load_command command;
		memcpy(&command, commands + cursor, sizeof(command));
		if (command.cmdsize < sizeof(command) || command.cmdsize > header.sizeofcmds - cursor ||
			(command.cmdsize & 7)) {
			goto out;
		}
		if (command.cmd == LC_NOTE) {
			if (command.cmdsize != sizeof(struct note_command)) {
				goto out;
			}
			struct note_command candidate;
			memcpy(&candidate, commands + cursor, sizeof(candidate));
			if (candidate.size > _LTH_NOTE_MAX_SIZE ||
				candidate.offset < sizeof(header) + (uint64_t)header.sizeofcmds ||
				candidate.offset > (uint64_t)st.st_size || candidate.size > (uint64_t)st.st_size - candidate.offset) {
					goto out;
				}
			if (candidate.offset + candidate.size > metadataEnd) {
				metadataEnd = candidate.offset + candidate.size;
			}
			if (strncmp(candidate.data_owner, owner, sizeof(candidate.data_owner)) == 0) {
				if (foundNote) {
					goto out;
				}
				note = candidate;
				foundNote = true;
			}
		}
		cursor += command.cmdsize;
	}
	if (cursor != header.sizeofcmds || !foundNote || !note.size || note.size > SIZE_MAX ||
		metadataEnd > SIZE_MAX - (vm_page_size - 1)) {
		goto out;
	}
	data = malloc((size_t)note.size);
	if (!data) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}
	if (pread(fd, data, (size_t)note.size, (off_t)note.offset) != (ssize_t)note.size) {
		goto out;
	}
	*dataOut = data;
	*sizeOut = (size_t)note.size;
	*codeOffsetOut = round_page((size_t)metadataEnd);
	data = NULL;
	kr = KERN_SUCCESS;
out:
	free(data);
	free(commands);
	return kr;
}

kern_return_t litehook_map_image(const char *path)
{
	if (!path || !path[0]) return KERN_INVALID_ARGUMENT;
	if (!litehook_trust_file_by_path) return KERN_NOT_SUPPORTED;
	int fd = open(path, O_RDONLY);
	if (fd < 0) return KERN_FAILURE;
	struct litehook_image_range *ranges = NULL;
	size_t noteSize = 0, codeOffset = 0;
	kern_return_t kr = _litehook_read_note(fd, "litehook", (void **)&ranges, &noteSize, &codeOffset);
	if (kr != KERN_SUCCESS) {
		goto out;
	}
	kr = KERN_INVALID_ARGUMENT;
	struct stat st;
	if (fstat(fd, &st) != 0 || noteSize % sizeof(*ranges)) {
		goto out;
	}

	size_t rangeCount = noteSize / sizeof(*ranges);

	for (size_t i = 0; i < rangeCount; i++) {
		struct litehook_image_range *range = &ranges[i];
		if (!range->target || !range->size || range->target % vm_page_size ||
			range->size % vm_page_size || range->fileOffset % vm_page_size ||
			range->size > UINTPTR_MAX - range->target || range->fileOffset < codeOffset ||
			range->fileOffset > (uint64_t)st.st_size || range->size > (uint64_t)st.st_size - range->fileOffset ||
			(i > 0 && range->target < ranges[i - 1].target + ranges[i - 1].size)) {
			goto out;
		}
	}

	if (litehook_trust_file_by_path(path) != 0) {
		kr = KERN_FAILURE;
		goto out;
	}

	kr = KERN_SUCCESS;
	for (size_t i = 0; i < rangeCount; i++) {
		void *mapping = mmap((void *)ranges[i].target, ranges[i].size, PROT_READ | PROT_EXEC,
			MAP_FIXED | MAP_PRIVATE, fd, ranges[i].fileOffset);
		if (mapping == MAP_FAILED) {
			kr = KERN_FAILURE;
			break;
		}
		sys_icache_invalidate((void *)ranges[i].target, ranges[i].size);
	}

out:
	free(ranges);
	close(fd);
	return kr;
}

kern_return_t litehook_hook_memory_image(void **target, void **source, size_t *sourceSize, int count)
{
	char imagePath[PATH_MAX];
	kern_return_t kr = litehook_prepare_image(target, source, sourceSize, count, NULL, imagePath, NULL);
	if (kr != KERN_SUCCESS || !imagePath[0]) {
		return kr;
	}
	kr = litehook_map_image(imagePath);
	unlink(imagePath);
	return kr;
}

kern_return_t litehook_hook_memory_default(void **target, void **source, size_t *sourceSize, int count)
{
	for (int i = 0; i < count; i++) {
		kern_return_t kr = litehook_unprotect((vm_address_t)target[i], sourceSize[i]);
		if (kr != KERN_SUCCESS) return kr;

		litehook_memcpy(target[i], source[i], sourceSize[i]);

		kr = litehook_protect((vm_address_t)target[i], sourceSize[i]);
		if (kr != KERN_SUCCESS) return kr;

		sys_icache_invalidate(target[i], sourceSize[i]);
	}
	return KERN_SUCCESS;
}

kern_return_t (*litehook_hook_memories)(void **target, void **source, size_t *sourceSize, int count) = litehook_hook_memory_image;

static kern_return_t litehook_hook_memory_single(void *target, void *source, size_t sourceSize)
{
	return litehook_hook_memories(&target, &source, &sourceSize, 1);
}

kern_return_t (*litehook_hook_memory)(void *target, void *source, size_t sourceSize) = litehook_hook_memory_single;

kern_return_t litehook_hook_function(void *source, void *target)
{
	return litehook_hook_functions(&source, &target, 1);
}

kern_return_t litehook_hook_functions(void **source, void **target, int count)
{
	if (count < 0) return KERN_INVALID_ARGUMENT;
	if (count == 0) return KERN_SUCCESS;

	void *sourceUnsigned[count];
	uint32_t hookBytes[count][5];
	void *hookSources[count];
	size_t hookSizes[count];
	for (int i = 0; i < count; i++) {
		sourceUnsigned[i] = ptrauth_strip(source[i], ptrauth_key_function_pointer);
		void *targetUnsigned = ptrauth_strip(target[i], ptrauth_key_function_pointer);

		hookBytes[i][0] = _lth_arm64_gen_movk(16, (uint64_t)targetUnsigned >>  0,  0);
		hookBytes[i][1] = _lth_arm64_gen_movk(16, (uint64_t)targetUnsigned >> 16, 16);
		hookBytes[i][2] = _lth_arm64_gen_movk(16, (uint64_t)targetUnsigned >> 32, 32);
		hookBytes[i][3] = _lth_arm64_gen_movk(16, (uint64_t)targetUnsigned >> 48, 48);
		hookBytes[i][4] = _lth_arm64_gen_br(16);
		hookSources[i] = hookBytes[i];
		hookSizes[i] = sizeof(hookBytes[i]);
	}

	return litehook_hook_memories(sourceUnsigned, hookSources, hookSizes, count);
}

void *_litehook_find_dsc_gap(size_t minimumSize)
{
	if (minimumSize == 0 || minimumSize > SIZE_MAX - (vm_page_size - 1)) {
		return NULL;
	}
	minimumSize = round_page(minimumSize);

	task_dyld_info_data_t dyldInfo;
	mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&dyldInfo, &count) != KERN_SUCCESS) {
		return NULL;
	}

	const struct dyld_all_image_infos *infos = (const struct dyld_all_image_infos *)dyldInfo.all_image_info_addr;
	if (!infos || infos->version < 15 || !infos->sharedCacheBaseAddress) {
		return NULL;
	}

	// Find the submap containing the cache header
	vm_address_t address = infos->sharedCacheBaseAddress;
	vm_size_t size = 0;
	natural_t depth = 0;
	vm_region_submap_info_data_64_t info;
	count = VM_REGION_SUBMAP_INFO_COUNT_64;
	
	kern_return_t kr = vm_region_recurse_64(mach_task_self(), &address, &size, &depth, (vm_region_recurse_info_t)&info, &count);
	if (kr != KERN_SUCCESS || !info.is_submap || size == 0 || size > UINTPTR_MAX - address ||
		address > infos->sharedCacheBaseAddress || infos->sharedCacheBaseAddress - address >= size) {
		return NULL;
	}

	vm_address_t submapEnd = address + size;
	vm_address_t cursor = address;
	depth++;

	while (cursor < submapEnd) {
		if (minimumSize > submapEnd - cursor) return NULL;
		address = cursor;
		count = VM_REGION_SUBMAP_INFO_COUNT_64;
		kr = vm_region_recurse_64(mach_task_self(), &address, &size, &depth, (vm_region_recurse_info_t)&info, &count);

		if (kr == KERN_INVALID_ADDRESS) {
			return (void *)cursor;
		}
		if (kr != KERN_SUCCESS) {
			return NULL;
		}
		if (address > cursor) {
			vm_address_t gapEnd = address < submapEnd ? address : submapEnd;
			if (minimumSize <= gapEnd - cursor) return (void *)cursor;
			if (address >= submapEnd) return NULL;
			cursor = address;
		}
		if (size == 0 || size > UINTPTR_MAX - address || address + size <= cursor) {
			return NULL;
		}
		if (info.is_submap) {
			depth++;
		} else {
			cursor = address + size;
		}
	}
	return NULL;
}

static int litehook_compare_dsc_hooks(const void *a, const void *b)
{
	uintptr_t first = (uintptr_t)((const struct litehook_hook_pair *)a)->source;
	uintptr_t second = (uintptr_t)((const struct litehook_hook_pair *)b)->source;
	return (first > second) - (first < second);
}

static int litehook_compare_dsc_sources(const void *a, const void *b)
{
	uintptr_t first = (uintptr_t)*(void *const *)a;
	uintptr_t second = (uintptr_t)*(void *const *)b;
	return (first > second) - (first < second);
}

kern_return_t litehook_prepare_dsc_hook(void **source, int count)
{
	if (count < 0) return KERN_INVALID_ARGUMENT;
	if (count > 0 && !source) return KERN_INVALID_ARGUMENT;

	if (_lth_dsc_installed & (_LTH_DSC_PREPARED | _LTH_DSC_INSTALLED)) {
		return KERN_FAILURE;
	}
	if (count == 0) {
		return KERN_SUCCESS;
	}
	if ((size_t)count > (_LTH_NOTE_MAX_SIZE - sizeof(struct litehook_dsc_info)) / sizeof(void *) ||
		(size_t)count > (SIZE_MAX - (vm_page_size - 1)) / sizeof(uint64_t)) {
		return KERN_INVALID_ARGUMENT;
	}

	// Get the dyld_shared_cache submap range
	task_dyld_info_data_t dyldInfo;
	mach_msg_type_number_t dyldInfoCount = TASK_DYLD_INFO_COUNT;
	kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&dyldInfo, &dyldInfoCount);
	if (kr != KERN_SUCCESS) {
		return kr;
	}

	const struct dyld_all_image_infos *infos = (const struct dyld_all_image_infos *)dyldInfo.all_image_info_addr;
	if (!infos || infos->version < 15 || !infos->sharedCacheBaseAddress) {
		return KERN_FAILURE;
	}

	uintptr_t dscStart = infos->sharedCacheBaseAddress;
	const struct dyld_cache_header *dscHeader = (const struct dyld_cache_header *)dscStart;
	if (dscHeader->sharedRegionSize == 0 || dscHeader->sharedRegionSize > UINTPTR_MAX - dscStart) {
		return KERN_FAILURE;
	}
	uintptr_t dscEnd = dscStart + dscHeader->sharedRegionSize;

	struct litehook_dsc_info *handoff = calloc(1, sizeof(*handoff) + (size_t)count * sizeof(*handoff->sources));
	if (!handoff) {
		return KERN_RESOURCE_SHORTAGE;
	}
	void **sources = handoff->sources;
	for (int i = 0; i < count; i++) {
		sources[i] = ptrauth_strip(source[i], ptrauth_key_function_pointer);
	}
	qsort(sources, (size_t)count, sizeof(*sources), litehook_compare_dsc_sources);
	if ((uintptr_t)sources[0] < dscStart || (uintptr_t)sources[count - 1] >= dscEnd) {
		free(handoff);
		return KERN_INVALID_ARGUMENT;
	}

	vm_size_t targetMapSize = round_page((size_t)count * sizeof(uint64_t));
	vm_address_t targetMap = (vm_address_t)_litehook_find_dsc_gap(targetMapSize);
	if (!targetMap) {
		free(handoff);
		return KERN_FAILURE;
	}
	kr = vm_map(mach_task_self(), &targetMap, targetMapSize, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
		MEMORY_OBJECT_NULL, 0, false, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
	if (kr != KERN_SUCCESS) {
		free(handoff);
		return kr;
	}
	for (int i = 0; i < count; i++) {
		uintptr_t slot = targetMap + (size_t)i * sizeof(uint64_t);
		if (!_lth_arm64_gen_adrp(16, (uintptr_t)sources[i], slot)) {
			vm_deallocate(mach_task_self(), targetMap, targetMapSize);
			free(handoff);
			return KERN_FAILURE;
		}
	}
	handoff->version = 1;
	memcpy(handoff->dsc_uuid, dscHeader->uuid, sizeof(handoff->dsc_uuid));
	handoff->offset_table = (void *)targetMap;
	handoff->count = count;
	void *sourceUnsigned[count];
	uint32_t hookBytes[count][4];
	void *hookSources[count];
	size_t hookSizes[count];
	for (int i = 0; i < count; i++) {
		sourceUnsigned[i] = sources[i];
		uintptr_t slot = targetMap + (size_t)i * sizeof(uint64_t);
		hookBytes[i][0] = _lth_arm64_gen_adrp(16, (uintptr_t)sources[i], slot);
		hookBytes[i][1] = _lth_arm64_gen_add(16, 16, slot & 0xFFF);
		hookBytes[i][2] = _lth_arm64_gen_ldr(17, 16, 0);
#ifdef __arm64e__
		hookBytes[i][3] = _lth_arm64_gen_braa(17, 16);
#else
		hookBytes[i][3] = _lth_arm64_gen_br(17);
#endif
		hookSources[i] = hookBytes[i];
		hookSizes[i] = sizeof(hookBytes[i]);
	}
	char imagePath[PATH_MAX];
	kr = litehook_prepare_image(sourceUnsigned, hookSources, hookSizes, count, "tmp/litehook.SYSTEM", imagePath, handoff);
	free(handoff);
	if (kr != KERN_SUCCESS) {
		vm_deallocate(mach_task_self(), targetMap, targetMapSize);
		return kr;
	}
	_lth_dsc_installed |= _LTH_DSC_PREPARED;
	return KERN_SUCCESS;
}

kern_return_t litehook_hook_dsc_functions(void **source, void **target, int count)
{
	if (count < 0 || (count > 0 && (!source || !target))) return KERN_INVALID_ARGUMENT;
	if (count == 0) return KERN_SUCCESS;
	if (_lth_dsc_installed & _LTH_DSC_INSTALLED) return KERN_FAILURE;

	char imagePath[PATH_MAX];
	kern_return_t kr = _litehook_image_path("tmp/litehook.SYSTEM", imagePath);
	if (kr != KERN_SUCCESS) {
		return kr;
	}

	int fd = open(imagePath, O_RDONLY);
	if (fd < 0) {
		return errno == ENOENT ? KERN_INVALID_ARGUMENT : KERN_FAILURE;
	}

	struct litehook_dsc_info *handoff = NULL;
	size_t handoffSize = 0, codeOffset = 0;
	kr = _litehook_read_note(fd, "litehook.dsc", (void **)&handoff, &handoffSize, &codeOffset);
	close(fd);

	if (kr != KERN_SUCCESS) {
		return kr;
	}
	kr = KERN_INVALID_ARGUMENT;
	if (handoffSize < sizeof(*handoff) || handoff->count != count ||
		(size_t)count > (SIZE_MAX - sizeof(*handoff)) / sizeof(*handoff->sources) ||
		handoffSize != sizeof(*handoff) + (size_t)count * sizeof(*handoff->sources) ||
		(size_t)count > (SIZE_MAX - (vm_page_size - 1)) / sizeof(uint64_t)) {
		goto out;
	}

	task_dyld_info_data_t dyldInfo;
	mach_msg_type_number_t dyldInfoCount = TASK_DYLD_INFO_COUNT;
	kr = task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&dyldInfo, &dyldInfoCount);
	if (kr != KERN_SUCCESS) {
		goto out;
	}
	const struct dyld_all_image_infos *infos = (const struct dyld_all_image_infos *)dyldInfo.all_image_info_addr;
	if (!infos || infos->version < 15 || !infos->sharedCacheBaseAddress) {
		kr = KERN_FAILURE;
		goto out;
	}
	const struct dyld_cache_header *dscHeader = (const struct dyld_cache_header *)(uintptr_t)infos->sharedCacheBaseAddress;
	if (memcmp(handoff->dsc_uuid, dscHeader->uuid, sizeof(handoff->dsc_uuid)) != 0) {
		kr = KERN_INVALID_ARGUMENT;
		goto out;
	}
	kr = KERN_INVALID_ARGUMENT;

	vm_address_t table = (vm_address_t)handoff->offset_table;
	vm_size_t tableSize = round_page((size_t)count * sizeof(uint64_t));
	if (!table || table % vm_page_size || tableSize > UINTPTR_MAX - table) {
		goto out;
	}

	struct litehook_hook_pair *hooks = malloc((size_t)count * sizeof(*hooks));
	if (!hooks) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}
	for (int i = 0; i < count; i++) {
		hooks[i] = (struct litehook_hook_pair){
			.source = ptrauth_strip(source[i], ptrauth_key_function_pointer),
			.target = target[i],
		};
	}
	qsort(hooks, (size_t)count, sizeof(*hooks), litehook_compare_dsc_hooks);
	for (int i = 0; i < count; i++) {
		if (hooks[i].source != handoff->sources[i]) {
			free(hooks);
			goto out;
		}
		if (!_lth_arm64_gen_adrp(16, (uintptr_t)hooks[i].source, table + (size_t)i * sizeof(uint64_t))) {
			free(hooks);
			goto out;
		}
	}
	kr = vm_map(mach_task_self(), &table, tableSize, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
		MEMORY_OBJECT_NULL, 0, false, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
	if (kr != KERN_SUCCESS) {
		free(hooks);
		goto out;
	}
	for (int i = 0; i < count; i++) {
		uintptr_t slot = table + (size_t)i * sizeof(uint64_t);
		void *targetUnsigned = ptrauth_strip(hooks[i].target, ptrauth_key_function_pointer);
		*(uint64_t *)slot = (uintptr_t)ptrauth_sign_unauthenticated(targetUnsigned, ptrauth_key_function_pointer, slot);
	}
	free(hooks);
	if (mprotect((void *)table, tableSize, PROT_READ) != 0) {
		kr = KERN_FAILURE;
		vm_deallocate(mach_task_self(), table, tableSize);
		_lth_dsc_installed &= (uint8_t)~_LTH_DSC_PREPARED;
		goto out;
	}

	_lth_dsc_installed = _LTH_DSC_INSTALLED;
	kr = litehook_map_image(imagePath);
out:
	free(handoff);
	return kr;
}

const char *litehook_locate_dsc(void)
{
	static char dscPath[PATH_MAX] = {};
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		char *dyldSharedRegion   = getenv("DYLD_SHARED_REGION");
		char *dyldSharedCacheDir = getenv("DYLD_SHARED_CACHE_DIR");
		if (dyldSharedRegion && dyldSharedCacheDir && !strcmp(dyldSharedRegion, "private")) {
			// If the local process uses a custom private dsc, use that as the path
			strlcpy(dscPath, dyldSharedCacheDir, PATH_MAX);
			strlcat(dscPath, "/dyld_shared_cache", PATH_MAX);
		}
		else if (!access("/System/Library/Caches/com.apple.dyld", F_OK)) /* iOS <=15 */ {
			strlcpy(dscPath, "/System/Library/Caches/com.apple.dyld/dyld_shared_cache", PATH_MAX);
		}
		else if (!access("/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld", F_OK)) /* iOS >=16 */ {
			strlcpy(dscPath, "/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache", PATH_MAX);
		}

		const char *suffixCandidates[] = {
			"_arm64e_x1",
			"_arm64e",
			"_arm64",
			"_armv7s",
			"_armv7",
		};
		char *rChar = &dscPath[strlen(dscPath)];
		for (int i = 0; i < sizeof(suffixCandidates)/sizeof(*suffixCandidates); i++) {
			*rChar = '\0';
			strlcat(dscPath, suffixCandidates[i], PATH_MAX);
			if (!access(dscPath, F_OK)) {
				break;
			}
		}
		if (access(dscPath, F_OK) != 0) strlcpy(dscPath, "", PATH_MAX);
	});
	return (const char *)dscPath;
}

uintptr_t litehook_get_dsc_slide(void)
{
	static uintptr_t slide = 0;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		task_dyld_info_data_t dyldInfo;
		uint32_t count = TASK_DYLD_INFO_COUNT;
		task_info(mach_task_self_, TASK_DYLD_INFO, (task_info_t)&dyldInfo, &count);
		struct dyld_all_image_infos *infos = (struct dyld_all_image_infos *)dyldInfo.all_image_info_addr;
		slide = infos->sharedCacheSlide;
	});
	return slide;
}

bool is_pointer_to_instructions(const mach_header_u *header, uintptr_t ptr)
{
	uint64_t vmBase = UINT64_MAX;
	const struct load_command *lc;

	lc = (const struct load_command *)((const uint8_t *)header + sizeof(mach_header_u));
	for (uint32_t i = 0; i < header->ncmds; i++) {
		if (lc->cmd == LC_SEGMENT_64) {
			const segment_command_u *seg = (const segment_command_u *)lc;
			if (strncmp(seg->segname, "__PAGEZERO", sizeof(seg->segname)) != 0) {
				if (seg->vmaddr < vmBase) {
					vmBase = seg->vmaddr;
				}
			} 
		}
		lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
	}

	lc = (const struct load_command *)((const uint8_t *)header + sizeof(mach_header_u));
	for (uint32_t i = 0; i < header->ncmds; i++) {
		if (lc->cmd == LC_SEGMENT_64) {
			const segment_command_u *seg = (const segment_command_u *)lc;
			const section_u *sect =
				(const section_u *)((const uint8_t *)seg + sizeof(segment_command_u));

			for (uint32_t s = 0; s < seg->nsects; s++, sect++) {
				uint64_t sectStart = (uintptr_t)header + (sect->addr - vmBase);
				uint64_t sectEnd   = sectStart + sect->size;

				if ((ptr >= sect->addr) && (ptr < sectEnd)) {
					return (sect->flags & S_ATTR_PURE_INSTRUCTIONS) ||
						   (sect->flags & S_ATTR_SOME_INSTRUCTIONS);
				}
			}
		}
		lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
	}

	return false;
}

void *_litehook_sign_if_executable(void *ptr, const mach_header_u *optHeader)
{
	const mach_header_u *header = optHeader;
	if (!header) {
		Dl_info info;
		if (!dladdr(ptr, &info)) { 
			return ptr;
		}
		header = (const mach_header_u *)info.dli_fbase;
	}
	if (!is_pointer_to_instructions(header, (uintptr_t)ptr)) {
		return ptr;
	}
	return ptrauth_sign_unauthenticated(ptr, ptrauth_key_function_pointer, 0);
}

void *litehook_find_symbol(const mach_header_u *header, const char *symbolName)
{
	uint64_t vmBase = UINT64_MAX;
	struct symtab_command *symtabCommand = NULL;
	segment_command_u *linkeditSegCommand = NULL;
	const struct load_command *lc;

	lc = (const struct load_command *)((const uint8_t *)header + sizeof(mach_header_u));
	for (uint32_t i = 0; i < header->ncmds; i++) {
		if (lc->cmd == LC_SYMTAB) {
			symtabCommand = (struct symtab_command *)lc;
		}
		else if (lc->cmd == LC_SEGMENT_U) {
			segment_command_u *seg = (segment_command_u *)lc;

			if (strncmp(seg->segname, "__PAGEZERO", sizeof(seg->segname)) != 0) {
				if (seg->vmaddr < vmBase) {
					vmBase = seg->vmaddr;
				}
			}

			if (!strncmp(seg->segname, "__LINKEDIT", sizeof(seg->segname))) {
				linkeditSegCommand = seg;
			}
		}
	
		lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
	}

	if (!symtabCommand || !linkeditSegCommand) return NULL;

	uint8_t *linkedit = (uint8_t *)((uintptr_t)header + (linkeditSegCommand->vmaddr - vmBase));

	nlist_u *syms = (nlist_u *)(linkedit + (symtabCommand->symoff - linkeditSegCommand->fileoff));
	char *strtbl = (char *)(linkedit + (symtabCommand->stroff - linkeditSegCommand->fileoff));
	size_t strtblSize = symtabCommand->strsize;

	for (uint32_t i = 0; i < symtabCommand->nsyms; i++) {
		nlist_u *symEntry = &syms[i];

		uint32_t stroff = symEntry->n_un.n_strx;
		if (stroff >= strtblSize) {
			continue;
		}

		if ((symEntry->n_type & N_TYPE) != N_SECT) {
			continue;
		}

		const char* curSymbolName = &strtbl[stroff];
		if (curSymbolName[0] == '\x00') {
			continue;
		}

		if (!strcmp(curSymbolName, symbolName)) {
			return _litehook_sign_if_executable((void *)((uintptr_t)header + (symEntry->n_value - vmBase)), header);
		}
	}

	return NULL;
}

void *litehook_find_dsc_symbol(const char *imagePath, const char *symbolName)
{
	const char *mainDSCPath = litehook_locate_dsc();
	if (!strlen(mainDSCPath)) return NULL;

	char symbolDSCPath[PATH_MAX];
	strcpy(symbolDSCPath, mainDSCPath);
	strcat(symbolDSCPath, ".symbols");

	void *symbol = NULL;

	FILE *mainDSC = fopen(mainDSCPath, "rb");
	if (!mainDSC) goto end;
	FILE *symbolDSC = fopen(symbolDSCPath, "rb") ?: mainDSC;

	int imageIndex = -1;

	struct dyld_cache_header mainHeader;
	if (fread(&mainHeader, sizeof(mainHeader), 1, mainDSC) != 1) goto end;

	for (int i = 0; i < mainHeader.imagesCount; i++) {
		struct dyld_cache_image_info imageInfo;
		fseek(mainDSC, mainHeader.imagesOffset + sizeof(imageInfo) * i, SEEK_SET);
		if (fread(&imageInfo, sizeof(imageInfo), 1, mainDSC) != 1) goto end;

		char path[PATH_MAX];
		fseek(mainDSC, imageInfo.pathFileOffset, SEEK_SET);
		if (fread(path, PATH_MAX, 1, mainDSC) != 1) goto end;

		if (!strcmp(path, imagePath)) {
			imageIndex = i;
			break;
		}
	}

	struct dyld_cache_header symbolHeader;
	if (fread(&symbolHeader, sizeof(symbolHeader), 1, symbolDSC) != 1) goto end;

	struct dyld_cache_local_symbols_info symbolInfo;
	fseek(symbolDSC, symbolHeader.localSymbolsOffset, SEEK_SET);
	if (fread(&symbolInfo, sizeof(symbolInfo), 1, symbolDSC) != 1) goto end;

	if (imageIndex >= symbolInfo.entriesCount) goto end;

	struct dyld_cache_local_symbols_entry_64 entry;

	if (mainHeader.mappingOffset >= offsetof(struct dyld_cache_header, symbolFileUUID)) {
		// New shared cache, dyld_cache_local_symbols_entry_64
		fseek(symbolDSC, symbolHeader.localSymbolsOffset + symbolInfo.entriesOffset + (sizeof(entry) * imageIndex), SEEK_SET);
		if (fread(&entry, sizeof(entry), 1, symbolDSC) != 1) goto end;
	}
	else {
		// Old shared cache, dyld_cache_local_symbols_entry
		struct dyld_cache_local_symbols_entry entryOld;
		fseek(symbolDSC, symbolHeader.localSymbolsOffset + symbolInfo.entriesOffset + (sizeof(entryOld) * imageIndex), SEEK_SET);
		if (fread(&entryOld, sizeof(entryOld), 1, symbolDSC) != 1) goto end;

		// Convert dyld_cache_local_symbols_entry to dyld_cache_local_symbols_entry_64
		entry = (struct dyld_cache_local_symbols_entry_64) {
			.dylibOffset = entryOld.dylibOffset,
			.nlistStartIndex = entryOld.nlistStartIndex,
			.nlistCount = entryOld.nlistCount,
		};
	}

	if ((entry.nlistStartIndex + entry.nlistCount) > symbolInfo.nlistCount) goto end;

	for (uint32_t i = entry.nlistStartIndex; i < entry.nlistStartIndex + entry.nlistCount; i++) {
		struct nlist_64 n;
		fseek(symbolDSC, symbolHeader.localSymbolsOffset + symbolInfo.nlistOffset + (sizeof(n) * i), SEEK_SET);
		if (fread(&n, sizeof(n), 1, symbolDSC) != 1) goto end;

		fseek(symbolDSC, symbolHeader.localSymbolsOffset + symbolInfo.stringsOffset + n.n_un.n_strx, SEEK_SET);
		size_t len = _lth_fstrlen(symbolDSC);
		char curSymbolName[len+1];
		if (fread(curSymbolName, len+1, 1, symbolDSC) != 1) goto end;
		if (!strcmp(curSymbolName, symbolName)) {
			symbol = _litehook_sign_if_executable((void *)(litehook_get_dsc_slide() + n.n_value), NULL);
		}
	}

end:
	if (mainDSC) {
		if (symbolDSC != mainDSC) {
			fclose(symbolDSC);
		}
		fclose(mainDSC);
	}

	return symbol;
}

void _litehook_rebind_symbol_in_section(const mach_header_u *targetHeader, section_u *section, void *replacee, void *replacement)
{
	char segname[sizeof(section->segname)+1];
	strlcpy(segname, section->segname, sizeof(segname));
	char sectname[sizeof(section->sectname)+1];
	strlcpy(sectname, section->sectname, sizeof(sectname));

	unsigned long sectionSize = 0;
	uint8_t *sectionStart = getsectiondata(targetHeader, segname, sectname, &sectionSize);

	bool auth = !strcmp(sectname, "__auth_got");

	void **symbolPointers = (void **)sectionStart;
	replacee = ptrauth_strip(ptrauth_auth_function(replacee, ptrauth_key_function_pointer, 0), ptrauth_key_function_pointer);

	for (uint32_t i = 0; i < (sectionSize / sizeof(void *)); i++) {
		void *symbolPointer = symbolPointers[i];
		if (!symbolPointer) continue;

		if (auth) symbolPointer = ptrauth_strip(ptrauth_auth_function(symbolPointers[i], ptrauth_key_function_pointer, &symbolPointers[i]), ptrauth_key_function_pointer);

		if (symbolPointer == replacee) {
#if __arm64__
			bool needsTPRORevert = false;
			if (os_tpro_is_supported()) {
				if (!os_thread_self_tpro_is_writeable()) {
					os_thread_self_restrict_tpro_to_rw();
					needsTPRORevert = true;
				}
			}
#endif
			litehook_unprotect((vm_address_t)&symbolPointers[i], sizeof(void *));
			if (auth) { 
				symbolPointers[i] = ptrauth_auth_and_resign(replacement, ptrauth_key_function_pointer, 0, ptrauth_key_process_independent_code, &symbolPointers[i]);
			}
			else {
				symbolPointers[i] = ptrauth_strip(replacement, ptrauth_key_function_pointer);
			}
#if __arm64__
			if (needsTPRORevert) {
				os_thread_self_restrict_tpro_to_ro();
			}
#endif
		}
	}
}

uint32_t gRebindCount = 0;
global_rebind *gRebinds = NULL;

void _litehook_apply_global_rebind(const mach_header_u *mh, global_rebind *rebind)
{
	if (mh != rebind->sourceHeader) {
		bool filterAllowed = true;
		if (rebind->exceptionFilter) filterAllowed = rebind->exceptionFilter(mh);
		if (filterAllowed) {
			litehook_rebind_symbol(mh, rebind->replacee, rebind->replacement, NULL);
		}
	}
}

void _litehook_apply_global_rebinds(const mach_header_u *mh, intptr_t vmaddr_slide)
{
	if (!gRebinds || gRebindCount == 0) return;

	for (uint32_t i = 0; i < gRebindCount; i++) {
		// Apply all existing rebinds for newly loaded image
		_litehook_apply_global_rebind(mh, &gRebinds[i]);
	}
}

void litehook_rebind_symbol(const mach_header_u *targetHeader, void *replacee, void *replacement, bool (*exceptionFilter)(const mach_header_u *header))
{
	if (targetHeader == LITEHOOK_REBIND_GLOBAL) {
		if (!replacee || !replacement) return;

		// We need the mach_header in which the replacement function lives, since we want to exclude it from the rebind
		Dl_info replacementInfo = {};
		if (dladdr(replacement, &replacementInfo) == 0) return;
		if (replacementInfo.dli_fname == NULL) return;
		const mach_header_u *sourceHeader = NULL;
		for (unsigned i = 0; i < _dyld_image_count(); i++) {
			if (!strcmp(_dyld_get_image_name(i), replacementInfo.dli_fname)) {
				sourceHeader = (const mach_header_u *)_dyld_get_image_header(i);
				break;
			}
		}
		if (!sourceHeader) return;

		if (!gRebinds) {
			_dyld_register_func_for_add_image((void (*)(const struct mach_header *, intptr_t))_litehook_apply_global_rebinds);
		}

		gRebinds = realloc(gRebinds, sizeof(global_rebind) * ++gRebindCount);

		global_rebind *rebind = &gRebinds[gRebindCount-1];
		rebind->sourceHeader = sourceHeader;
		rebind->replacee = replacee;
		rebind->replacement = replacement;
		rebind->exceptionFilter = exceptionFilter;

		for (uint32_t i = 0; i < _dyld_image_count(); i++) {
			const mach_header_u *header = (const mach_header_u *)_dyld_get_image_header(i);
			// Apply new rebind for all already loaded images
			_litehook_apply_global_rebind(header, rebind);
		}
	}
	else {
		const struct load_command *lc;

		lc = (const struct load_command *)((const uint8_t *)targetHeader + sizeof(mach_header_u));
		for(int i = 0; i < targetHeader->ncmds; i++) {
			if (lc->cmd == LC_SEGMENT_U) {
				segment_command_u *seg = (segment_command_u *)lc;
				if (!strncmp(seg->segname, "__AUTH_CONST", sizeof(seg->segname)) ||
					!strncmp(seg->segname, "__DATA_CONST", sizeof(seg->segname)) ||
					!strncmp(seg->segname, "__DATA", sizeof(seg->segname))) {
					section_u *sections = (void *)((uintptr_t)lc + sizeof(segment_command_u));
					for (int j = 0; j < seg->nsects; j++) {
						if ((sections[j].flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS || 
							(sections[j].flags & SECTION_TYPE) == S_NON_LAZY_SYMBOL_POINTERS) {
							_litehook_rebind_symbol_in_section(targetHeader, &sections[j], replacee, replacement);
						}
					}
				}
			}

			lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
		}
	}
}
