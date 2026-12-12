/* ===========================================================================
 * QuantaVirt Hypervisor - Boot String Functions
 * File: boot/include/boot/string.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * String manipulation functions for QuantaVirt bootloader.
 * Freestanding implementation - no libc dependency.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_STRING_H
#define QUANTAVIRT_BOOT_STRING_H

#include <boot/types.h>

/* ===========================================================================
 * Memory Functions
 * ===========================================================================
 */

/**
 * Copy memory area
 *
 * @param dest      Destination buffer
 * @param src       Source buffer
 * @param n         Number of bytes to copy
 * @return          Pointer to destination
 *
 * Note: Source and destination must not overlap. Use memmove for overlapping.
 */
void *memcpy(void *dest, const void *src, size_t n);

/**
 * Copy memory area (overlapping safe)
 *
 * @param dest      Destination buffer
 * @param src       Source buffer
 * @param n         Number of bytes to copy
 * @return          Pointer to destination
 */
void *memmove(void *dest, const void *src, size_t n);

/**
 * Fill memory with a constant byte
 *
 * @param s         Memory area to fill
 * @param c         Byte value to set
 * @param n         Number of bytes to fill
 * @return          Pointer to memory area
 */
void *memset(void *s, int c, size_t n);

/**
 * Compare memory areas
 *
 * @param s1        First memory area
 * @param s2        Second memory area
 * @param n         Number of bytes to compare
 * @return          < 0 if s1 < s2, 0 if equal, > 0 if s1 > s2
 */
int memcmp(const void *s1, const void *s2, size_t n);

/* ===========================================================================
 * String Length Functions
 * ===========================================================================
 */

/**
 * Calculate the length of a null-terminated string
 * 
 * @param s         Pointer to null-terminated string
 * @return          Number of characters (not including null terminator)
 */
size_t strlen(const char *s);

/**
 * Calculate the length of a string with a maximum limit
 * 
 * @param s         Pointer to string
 * @param maxlen    Maximum number of characters to check
 * @return          Length of string or maxlen if no null terminator found
 */
size_t strnlen(const char *s, size_t maxlen);

/* ===========================================================================
 * String Copy Functions
 * ===========================================================================
 */

/**
 * Copy a string
 * 
 * @param dest      Destination buffer
 * @param src       Source string
 * @return          Pointer to destination
 * 
 * Warning: Does not check for buffer overflow. Use strncpy for safety.
 */
char *strcpy(char *dest, const char *src);

/**
 * Copy a string with length limit
 * 
 * @param dest      Destination buffer
 * @param src       Source string
 * @param n         Maximum number of characters to copy
 * @return          Pointer to destination
 * 
 * Note: If src is shorter than n, dest is padded with null bytes.
 *       If src is longer than n, dest will NOT be null-terminated.
 */
char *strncpy(char *dest, const char *src, size_t n);

/**
 * Copy a string with guaranteed null termination
 * 
 * @param dest      Destination buffer
 * @param src       Source string
 * @param size      Size of destination buffer
 * @return          Length of src (may be >= size if truncated)
 */
size_t strlcpy(char *dest, const char *src, size_t size);

/* ===========================================================================
 * String Concatenation Functions
 * ===========================================================================
 */

/**
 * Concatenate two strings
 * 
 * @param dest      Destination string
 * @param src       Source string to append
 * @return          Pointer to destination
 * 
 * Warning: Does not check for buffer overflow. Use strncat for safety.
 */
char *strcat(char *dest, const char *src);

/**
 * Concatenate strings with length limit
 * 
 * @param dest      Destination string
 * @param src       Source string to append
 * @param n         Maximum number of characters to append
 * @return          Pointer to destination
 */
char *strncat(char *dest, const char *src, size_t n);

/**
 * Concatenate strings with guaranteed null termination
 * 
 * @param dest      Destination buffer
 * @param src       Source string to append
 * @param size      Total size of destination buffer
 * @return          Length of resulting string (may be >= size if truncated)
 */
size_t strlcat(char *dest, const char *src, size_t size);

/* ===========================================================================
 * String Comparison Functions
 * ===========================================================================
 */

/**
 * Compare two strings
 * 
 * @param s1        First string
 * @param s2        Second string
 * @return          < 0 if s1 < s2, 0 if equal, > 0 if s1 > s2
 */
int strcmp(const char *s1, const char *s2);

/**
 * Compare strings with length limit
 * 
 * @param s1        First string
 * @param s2        Second string
 * @param n         Maximum number of characters to compare
 * @return          < 0 if s1 < s2, 0 if equal, > 0 if s1 > s2
 */
int strncmp(const char *s1, const char *s2, size_t n);

/**
 * Case-insensitive string comparison
 * 
 * @param s1        First string
 * @param s2        Second string
 * @return          < 0 if s1 < s2, 0 if equal, > 0 if s1 > s2
 */
int strcasecmp(const char *s1, const char *s2);

/**
 * Case-insensitive string comparison with length limit
 * 
 * @param s1        First string
 * @param s2        Second string
 * @param n         Maximum number of characters to compare
 * @return          < 0 if s1 < s2, 0 if equal, > 0 if s1 > s2
 */
int strncasecmp(const char *s1, const char *s2, size_t n);

/* ===========================================================================
 * String Search Functions
 * ===========================================================================
 */

/**
 * Find first occurrence of character in string
 * 
 * @param s         String to search
 * @param c         Character to find
 * @return          Pointer to first occurrence, or NULL if not found
 */
char *strchr(const char *s, int c);

/**
 * Find last occurrence of character in string
 * 
 * @param s         String to search
 * @param c         Character to find
 * @return          Pointer to last occurrence, or NULL if not found
 */
char *strrchr(const char *s, int c);

/**
 * Find first occurrence of substring
 * 
 * @param haystack  String to search in
 * @param needle    Substring to find
 * @return          Pointer to start of substring, or NULL if not found
 */
char *strstr(const char *haystack, const char *needle);

/**
 * Find first occurrence of any character from set
 * 
 * @param s         String to search
 * @param accept    Set of characters to find
 * @return          Pointer to first matching character, or NULL
 */
char *strpbrk(const char *s, const char *accept);

/**
 * Get length of initial segment containing only characters from set
 * 
 * @param s         String to search
 * @param accept    Set of acceptable characters
 * @return          Length of initial matching segment
 */
size_t strspn(const char *s, const char *accept);

/**
 * Get length of initial segment not containing characters from set
 * 
 * @param s         String to search
 * @param reject    Set of characters to reject
 * @return          Length of initial segment without matching characters
 */
size_t strcspn(const char *s, const char *reject);

/* ===========================================================================
 * String Tokenization
 * ===========================================================================
 */

/**
 * Tokenize string (modifies original string)
 * 
 * @param str       String to tokenize (NULL to continue)
 * @param delim     Delimiter characters
 * @return          Pointer to next token, or NULL if no more tokens
 * 
 * Note: This function is not reentrant. Use strtok_r for thread safety.
 */
char *strtok(char *str, const char *delim);

/**
 * Reentrant string tokenization
 * 
 * @param str       String to tokenize (NULL to continue)
 * @param delim     Delimiter characters
 * @param saveptr   Pointer to save state between calls
 * @return          Pointer to next token, or NULL if no more tokens
 */
char *strtok_r(char *str, const char *delim, char **saveptr);

/* ===========================================================================
 * String Conversion Functions
 * ===========================================================================
 */

/**
 * Convert string to long integer
 * 
 * @param nptr      String to convert
 * @param endptr    If not NULL, stores address of first invalid character
 * @param base      Number base (0 for auto-detect, 2-36)
 * @return          Converted value
 */
long strtol(const char *nptr, char **endptr, int base);

/**
 * Convert string to unsigned long integer
 * 
 * @param nptr      String to convert
 * @param endptr    If not NULL, stores address of first invalid character
 * @param base      Number base (0 for auto-detect, 2-36)
 * @return          Converted value
 */
unsigned long strtoul(const char *nptr, char **endptr, int base);

/**
 * Convert string to 64-bit integer
 * 
 * @param nptr      String to convert
 * @param endptr    If not NULL, stores address of first invalid character
 * @param base      Number base (0 for auto-detect, 2-36)
 * @return          Converted value
 */
long long strtoll(const char *nptr, char **endptr, int base);

/**
 * Convert string to unsigned 64-bit integer
 * 
 * @param nptr      String to convert
 * @param endptr    If not NULL, stores address of first invalid character
 * @param base      Number base (0 for auto-detect, 2-36)
 * @return          Converted value
 */
unsigned long long strtoull(const char *nptr, char **endptr, int base);

/**
 * Convert string to integer (simplified)
 * 
 * @param s         String to convert
 * @return          Converted integer value
 */
int atoi(const char *s);

/**
 * Convert string to long (simplified)
 * 
 * @param s         String to convert
 * @return          Converted long value
 */
long atol(const char *s);

/* ===========================================================================
 * Integer to String Conversion
 * ===========================================================================
 */

/**
 * Convert integer to string
 * 
 * @param value     Value to convert
 * @param str       Buffer to store result
 * @param base      Number base (2-36)
 * @return          Pointer to str
 */
char *itoa(int value, char *str, int base);

/**
 * Convert unsigned integer to string
 * 
 * @param value     Value to convert
 * @param str       Buffer to store result
 * @param base      Number base (2-36)
 * @return          Pointer to str
 */
char *utoa(unsigned int value, char *str, int base);

/**
 * Convert 64-bit integer to string
 * 
 * @param value     Value to convert
 * @param str       Buffer to store result
 * @param base      Number base (2-36)
 * @return          Pointer to str
 */
char *lltoa(long long value, char *str, int base);

/**
 * Convert unsigned 64-bit integer to string
 * 
 * @param value     Value to convert
 * @param str       Buffer to store result
 * @param base      Number base (2-36)
 * @return          Pointer to str
 */
char *ulltoa(unsigned long long value, char *str, int base);

/* ===========================================================================
 * Character Classification and Conversion
 * ===========================================================================
 */

/**
 * Check if character is alphanumeric
 */
static inline int isalnum(int c)
{
    return (c >= 'a' && c <= 'z') || 
           (c >= 'A' && c <= 'Z') || 
           (c >= '0' && c <= '9');
}

/**
 * Check if character is alphabetic
 */
static inline int isalpha(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/**
 * Check if character is a digit
 */
static inline int isdigit(int c)
{
    return c >= '0' && c <= '9';
}

/**
 * Check if character is a hexadecimal digit
 */
static inline int isxdigit(int c)
{
    return (c >= '0' && c <= '9') || 
           (c >= 'a' && c <= 'f') || 
           (c >= 'A' && c <= 'F');
}

/**
 * Check if character is lowercase
 */
static inline int islower(int c)
{
    return c >= 'a' && c <= 'z';
}

/**
 * Check if character is uppercase
 */
static inline int isupper(int c)
{
    return c >= 'A' && c <= 'Z';
}

/**
 * Check if character is whitespace
 */
static inline int isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || 
           c == '\r' || c == '\f' || c == '\v';
}

/**
 * Check if character is printable
 */
static inline int isprint(int c)
{
    return c >= 0x20 && c <= 0x7E;
}

/**
 * Convert character to lowercase
 */
static inline int tolower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + ('a' - 'A');
    return c;
}

/**
 * Convert character to uppercase
 */
static inline int toupper(int c)
{
    if (c >= 'a' && c <= 'z')
        return c - ('a' - 'A');
    return c;
}

/* ===========================================================================
 * GUID/UUID String Functions
 * ===========================================================================
 */

/**
 * Convert GUID to string
 * 
 * @param guid      16-byte GUID
 * @param str       Buffer for string (must be at least 37 bytes)
 * @return          Pointer to str
 * 
 * Output format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
 */
char *guid_to_string(const uint8_t *guid, char *str);

/**
 * Parse GUID from string
 * 
 * @param str       GUID string
 * @param guid      16-byte buffer for result
 * @return          0 on success, -1 on parse error
 */
int string_to_guid(const char *str, uint8_t *guid);

/**
 * True if @cmdline (may be NULL) has @token as a whole space-separated
 * word, e.g. "debug_monitor=1" or "nested_vmx=1".
 */
bool cmdline_has_token(const char *cmdline, const char *token);

#endif /* QUANTAVIRT_BOOT_STRING_H */
