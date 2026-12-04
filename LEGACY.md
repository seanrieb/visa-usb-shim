# Experimental legacy EasyPower support

This branch adds an x86 build for original SIGLENT EasyPower (not EasyPowerX). The original executable imports VISA32.dll by ordinal. The supplied export definition preserves all ten observed imports and includes five additional named exports. Formatted calls are forwarded through the vendor's va_list interfaces with the existing session pacing. No response rewriting or firmware protocol changes are implemented.

The x64 build remains available through build.cmd; use build-x86.cmd for the x86 target. Initialize vcvarsall.bat with x86 (or x64_x86 from an x64 host) first. Copy the original EasyPower installation to a writable test directory and put visa32.dll and visa_proxy.ini beside EasyPower.exe. Do not replace any system DLL. Confirm machine 14C and exports 129,130,131,132,141,256,257,260,269,271. Close all instrument clients before testing.

This is an uncompiled, untested experimental branch. Verify connection and inspect IO Monitor before initiating any firmware transfer. An earlier upgrade under EasyPowerX failed during a concurrent VISA exclusive lock; this branch does not fix resource contention. Do not use it for firmware flashing until a reliable vendor-supported recovery path and exclusive access are established. Firmware recovery on native supported Windows is preferable.
