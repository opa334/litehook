TARGET = litehook_tests

CC = clang

CFLAGS_MACOS = -arch arm64 -arch arm64e
CFLAGS_IOS   = -isysroot $(shell xcrun --sdk iphoneos --show-sdk-path) -arch arm64 -arch arm64e -miphoneos-version-min=10.0
CFLAGS       = -I../src -I../external/include -I../../../../ChOma/src
LDFLAGS      = -framework Foundation -framework CoreServices -framework Security

all: $(TARGET).ios $(TARGET).macos sign

sign: $(TARGET).ios
	@ldid -Sentitlements.plist $<

$(TARGET).ios: $(wildcard *.c ../src/*.c)
	$(CC) $(CFLAGS) $(CFLAGS_IOS) -L$../../../../ChOma/output/ios/lib -lchoma $(LDFLAGS) -o $@ $^

$(TARGET).macos: $(wildcard *.c ../src/*.c)
	$(CC) $(CFLAGS) $(CFLAGS_MACOS) -L$../../../../ChOma/output/macos/lib -lchoma $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET).macos
	@rm -f $(TARGET).ios