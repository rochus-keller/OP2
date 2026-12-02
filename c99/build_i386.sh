gcc *.c ../system/*.c ./system/*.c ./i386/*.c ../tools/driver.c -I. -Isystem -Ii386 -lm -lgc -std=c99 -O2 -D__NO_STRING_INLINES -o op2
