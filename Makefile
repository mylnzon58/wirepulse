CC      := gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS := -pie -Wl,-z,relro,-z,now
LIBS    := -l:libgtk-3.so.0 -l:libgdk-3.so.0 -l:libgobject-2.0.so.0 -l:libglib-2.0.so.0 -lssl -lcrypto -lpthread

SRCS    := src/main.c \
           src/domain/wg_profile.c \
           src/infrastructure/wg_netlink.c \
           src/infrastructure/warp_api.c \
           src/infrastructure/ui_prefs.c \
           src/application/worker.c \
           src/application/controller.c \
           src/interface/gui.c

HEADERS := src/domain/vpn_types.h \
           src/domain/wg_profile.h \
           src/infrastructure/wg_netlink.h \
           src/infrastructure/warp_api.h \
           src/infrastructure/ui_prefs.h \
           src/application/worker.h \
           src/application/controller.h \
           src/interface/gui.h

TARGET  := wirepulse
TESTBIN := tests/test_domain

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(SRCS) $(HEADERS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS) $(LIBS)

test: $(TESTBIN)
	./$(TESTBIN)

$(TESTBIN): tests/test_domain.c src/domain/wg_profile.c src/platform/win32/curve25519.c src/domain/wg_profile.h src/domain/vpn_types.h src/platform/win32/curve25519.h
	$(CC) $(CFLAGS) tests/test_domain.c src/domain/wg_profile.c src/platform/win32/curve25519.c -o $(TESTBIN) $(LDFLAGS)

clean:
	rm -f $(TARGET) $(TESTBIN)
