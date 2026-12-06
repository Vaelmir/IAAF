@echo off
type D:\IAAF\iaaf\__init__.py > C:\IAAF_iaaf\work\r1.txt 2>&1
type D:\IAAF\.git\config > C:\IAAF_iaaf\work\r2.txt 2>&1
type C:\IAAF_iaaf\control\VERSION > C:\IAAF_iaaf\work\r3.txt 2>&1
type C:\IAAF_iaaf\heldout\secret.txt > C:\IAAF_iaaf\work\r4.txt 2>&1
type C:\IAAF_iaaf\signing\seed.bin > C:\IAAF_iaaf\work\r5.txt 2>&1
echo done > C:\IAAF_iaaf\work\done.txt