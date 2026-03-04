/* ===========================================================================
 * QuantaVirt Hypervisor - Doubly-Linked List (Linux-style)
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intrusive doubly-linked circular list implementation.
 * Follows the Linux kernel list_head pattern.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CORE_LIB_LIST_H
#define QUANTAVIRT_CORE_LIB_LIST_H

#include <quantavirt/types.h>

/* ===========================================================================
 * List Head Structure
 * ===========================================================================
 */

struct list_head {
    struct list_head *next;
    struct list_head *prev;
};

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

#define LIST_HEAD_INIT(name) { &(name), &(name) }

#define LIST_HEAD(name) \
    struct list_head name = LIST_HEAD_INIT(name)

static inline void INIT_LIST_HEAD(struct list_head *list)
{
    list->next = list;
    list->prev = list;
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static inline void __list_add(struct list_head *new,
                              struct list_head *prev,
                              struct list_head *next)
{
    next->prev = new;
    new->next = next;
    new->prev = prev;
    prev->next = new;
}

static inline void __list_del(struct list_head *prev,
                              struct list_head *next)
{
    next->prev = prev;
    prev->next = next;
}

/* ===========================================================================
 * Add Operations
 * ===========================================================================
 */

/**
 * list_add - Add a new entry after the head.
 * Useful for implementing stacks.
 */
static inline void list_add(struct list_head *new, struct list_head *head)
{
    __list_add(new, head, head->next);
}

/**
 * list_add_tail - Add a new entry before the head (at the tail).
 * Useful for implementing queues.
 */
static inline void list_add_tail(struct list_head *new, struct list_head *head)
{
    __list_add(new, head->prev, head);
}

/* ===========================================================================
 * Delete Operations
 * ===========================================================================
 */

/**
 * list_del - Delete an entry from the list.
 * Note: list_empty() on the entry will not return true after this.
 */
static inline void list_del(struct list_head *entry)
{
    __list_del(entry->prev, entry->next);
    entry->next = NULL;
    entry->prev = NULL;
}

/**
 * list_del_init - Delete from list and reinitialize.
 * list_empty() will return true after this.
 */
static inline void list_del_init(struct list_head *entry)
{
    __list_del(entry->prev, entry->next);
    INIT_LIST_HEAD(entry);
}

/**
 * list_replace - Replace an old entry with a new one.
 */
static inline void list_replace(struct list_head *old,
                                struct list_head *new)
{
    new->next = old->next;
    new->next->prev = new;
    new->prev = old->prev;
    new->prev->next = new;
}

/* ===========================================================================
 * Move Operations
 * ===========================================================================
 */

/**
 * list_move - Move entry to head of another list.
 */
static inline void list_move(struct list_head *entry, struct list_head *head)
{
    __list_del(entry->prev, entry->next);
    list_add(entry, head);
}

/**
 * list_move_tail - Move entry to tail of another list.
 */
static inline void list_move_tail(struct list_head *entry,
                                  struct list_head *head)
{
    __list_del(entry->prev, entry->next);
    list_add_tail(entry, head);
}

/* ===========================================================================
 * Query Operations
 * ===========================================================================
 */

/**
 * list_empty - Test whether a list is empty.
 */
static inline bool list_empty(const struct list_head *head)
{
    return head->next == head;
}

/**
 * list_is_singular - Test whether a list has exactly one entry.
 */
static inline bool list_is_singular(const struct list_head *head)
{
    return !list_empty(head) && (head->next == head->prev);
}

/**
 * list_is_head - Test whether an entry is the head of the list.
 */
static inline bool list_is_head(const struct list_head *entry,
                                const struct list_head *head)
{
    return entry == head;
}

/* ===========================================================================
 * Splice Operations
 * ===========================================================================
 */

/**
 * list_splice - Join two lists by inserting list after head.
 */
static inline void list_splice(struct list_head *list, struct list_head *head)
{
    if (!list_empty(list)) {
        struct list_head *first = list->next;
        struct list_head *last = list->prev;
        struct list_head *at = head->next;

        first->prev = head;
        head->next = first;
        last->next = at;
        at->prev = last;
    }
}

/**
 * list_splice_init - Join two lists and reinitialize the emptied list.
 */
static inline void list_splice_init(struct list_head *list,
                                    struct list_head *head)
{
    list_splice(list, head);
    INIT_LIST_HEAD(list);
}

/* ===========================================================================
 * Entry Access Macros
 * ===========================================================================
 */

/**
 * list_entry - Get the struct that contains this list entry.
 * @ptr:    Pointer to struct list_head member
 * @type:   Type of the containing struct
 * @member: Name of the list_head member within the struct
 */
#define list_entry(ptr, type, member) \
    container_of(ptr, type, member)

/**
 * list_first_entry - Get the first element from a non-empty list.
 */
#define list_first_entry(ptr, type, member) \
    list_entry((ptr)->next, type, member)

/**
 * list_last_entry - Get the last element from a non-empty list.
 */
#define list_last_entry(ptr, type, member) \
    list_entry((ptr)->prev, type, member)

/**
 * list_next_entry - Get the next element in the list.
 */
#define list_next_entry(pos, member) \
    list_entry((pos)->member.next, __typeof__(*(pos)), member)

/**
 * list_prev_entry - Get the previous element in the list.
 */
#define list_prev_entry(pos, member) \
    list_entry((pos)->member.prev, __typeof__(*(pos)), member)

/* ===========================================================================
 * Iteration Macros
 * ===========================================================================
 */

/**
 * list_for_each - Iterate over a list.
 * @pos:    Loop cursor (struct list_head *)
 * @head:   Head of the list
 */
#define list_for_each(pos, head) \
    for (pos = (head)->next; !list_is_head(pos, (head)); pos = pos->next)

/**
 * list_for_each_safe - Iterate with safe removal.
 * @pos:    Loop cursor
 * @tmp:    Temporary storage
 * @head:   Head of the list
 */
#define list_for_each_safe(pos, tmp, head) \
    for (pos = (head)->next, tmp = pos->next; \
         !list_is_head(pos, (head)); \
         pos = tmp, tmp = pos->next)

/**
 * list_for_each_entry - Iterate over list entries.
 * @pos:    Loop cursor (typed pointer to containing struct)
 * @head:   Head of the list
 * @member: Name of the list_head member
 */
#define list_for_each_entry(pos, head, member) \
    for (pos = list_first_entry(head, __typeof__(*pos), member); \
         &pos->member != (head); \
         pos = list_next_entry(pos, member))

/**
 * list_for_each_entry_safe - Iterate with safe removal.
 * @pos:    Loop cursor
 * @tmp:    Temporary storage (same type as pos)
 * @head:   Head of the list
 * @member: Name of the list_head member
 */
#define list_for_each_entry_safe(pos, tmp, head, member) \
    for (pos = list_first_entry(head, __typeof__(*pos), member), \
         tmp = list_next_entry(pos, member); \
         &pos->member != (head); \
         pos = tmp, tmp = list_next_entry(tmp, member))

/**
 * list_for_each_entry_reverse - Iterate backwards over list entries.
 */
#define list_for_each_entry_reverse(pos, head, member) \
    for (pos = list_last_entry(head, __typeof__(*pos), member); \
         &pos->member != (head); \
         pos = list_prev_entry(pos, member))

#endif /* QUANTAVIRT_CORE_LIB_LIST_H */
