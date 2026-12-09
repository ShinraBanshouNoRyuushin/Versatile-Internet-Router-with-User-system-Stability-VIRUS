CXX ?= g++
WINDRES ?= windres
CXXFLAGS := -std=c++23 -O2 -Wall -Wextra -municode -DUNICODE -D_UNICODE
LDFLAGS_GUI := -mwindows -static -static-libgcc -static-libstdc++ -lws2_32 -liphlpapi -lwinhttp -lpsapi -lcomctl32 -lcomdlg32 -lshell32 -lgdi32 -lgdiplus -luser32 -ladvapi32
LDFLAGS_TEST := -static -static-libgcc -static-libstdc++ -lws2_32 -liphlpapi -lwinhttp -lpsapi

.PHONY: all clean test

all: VIRUS.exe test_virus_core.exe

virus_res.o: src/virus.rc src/virus.manifest src/virus.ico
	$(WINDRES) src/virus.rc -O coff -o virus_res.o

VIRUS.exe: src/main.cpp virus_res.o src/version.hpp src/app_settings.hpp src/dpi_engine.hpp src/dns_resolver.hpp src/ppx_config.hpp src/rule_engine.hpp src/adapter_monitor.hpp src/stability_guard.hpp src/proxy_client.hpp src/singbox_bridge.hpp src/router_engine.hpp src/gui_dialogs.hpp src/gui_main.hpp
	$(CXX) $(CXXFLAGS) src/main.cpp virus_res.o -o VIRUS.exe $(LDFLAGS_GUI)
	strip VIRUS.exe

test_virus_core.exe: tests/test_virus_core.cpp src/version.hpp src/app_settings.hpp src/dpi_engine.hpp src/dns_resolver.hpp src/ppx_config.hpp src/rule_engine.hpp src/singbox_bridge.hpp
	$(CXX) -std=c++23 -O2 -Wall -Wextra tests/test_virus_core.cpp -o test_virus_core.exe $(LDFLAGS_TEST)

test: test_virus_core.exe
	./test_virus_core.exe

clean:
	rm -f VIRUS.exe test_virus_core.exe virus_res.o
