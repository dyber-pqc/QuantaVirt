/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Red-Black Tree Implementation
 *
 * Self-balancing binary search tree for O(log n) insertion, deletion,
 * and lookup. Used for memory region tracking, timer management, and
 * interval-based data structures throughout the hypervisor.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Red-Black Tree Types
 * =========================================================================== */

typedef enum {
    RB_RED   = 0,
    RB_BLACK = 1,
} rb_color_t;

typedef struct rb_node {
    struct rb_node *parent;
    struct rb_node *left;
    struct rb_node *right;
    rb_color_t color;
    uint64_t key;
    void *data;
} rb_node_t;

typedef struct rb_tree {
    rb_node_t *root;
    uint32_t count;
    int (*compare)(uint64_t a, uint64_t b);
} rb_tree_t;

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

static inline rb_node_t *rb_parent(rb_node_t *node)
{
    return node ? node->parent : NULL;
}

static inline rb_node_t *rb_grandparent(rb_node_t *node)
{
    return rb_parent(rb_parent(node));
}

static inline rb_node_t *rb_uncle(rb_node_t *node)
{
    rb_node_t *gp = rb_grandparent(node);

    if (!gp)
        return NULL;

    if (node->parent == gp->left)
        return gp->right;
    else
        return gp->left;
}

static inline bool rb_is_red(rb_node_t *node)
{
    return node && node->color == RB_RED;
}

static inline bool rb_is_black(rb_node_t *node)
{
    return !node || node->color == RB_BLACK;
}

static int rb_default_compare(uint64_t a, uint64_t b)
{
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

/* ===========================================================================
 * Tree Rotations
 * =========================================================================== */

static void rb_rotate_left(rb_tree_t *tree, rb_node_t *node)
{
    rb_node_t *right = node->right;

    node->right = right->left;
    if (right->left)
        right->left->parent = node;

    right->parent = node->parent;

    if (!node->parent)
        tree->root = right;
    else if (node == node->parent->left)
        node->parent->left = right;
    else
        node->parent->right = right;

    right->left = node;
    node->parent = right;
}

static void rb_rotate_right(rb_tree_t *tree, rb_node_t *node)
{
    rb_node_t *left = node->left;

    node->left = left->right;
    if (left->right)
        left->right->parent = node;

    left->parent = node->parent;

    if (!node->parent)
        tree->root = left;
    else if (node == node->parent->right)
        node->parent->right = left;
    else
        node->parent->left = left;

    left->right = node;
    node->parent = left;
}

/* ===========================================================================
 * Insertion Fix-Up
 * =========================================================================== */

static void rb_insert_fixup(rb_tree_t *tree, rb_node_t *node)
{
    while (node != tree->root && rb_is_red(node->parent)) {
        rb_node_t *uncle = rb_uncle(node);
        rb_node_t *gp = rb_grandparent(node);

        if (rb_is_red(uncle)) {
            /* Case 1: Uncle is red - recolor */
            node->parent->color = RB_BLACK;
            uncle->color = RB_BLACK;
            gp->color = RB_RED;
            node = gp;
        } else {
            if (node->parent == gp->left) {
                if (node == node->parent->right) {
                    /* Case 2: Node is right child - left rotate */
                    node = node->parent;
                    rb_rotate_left(tree, node);
                    gp = rb_grandparent(node);
                }
                /* Case 3: Node is left child - right rotate */
                node->parent->color = RB_BLACK;
                gp->color = RB_RED;
                rb_rotate_right(tree, gp);
            } else {
                if (node == node->parent->left) {
                    /* Case 2 mirror: left child - right rotate */
                    node = node->parent;
                    rb_rotate_right(tree, node);
                    gp = rb_grandparent(node);
                }
                /* Case 3 mirror: right child - left rotate */
                node->parent->color = RB_BLACK;
                gp->color = RB_RED;
                rb_rotate_left(tree, gp);
            }
        }
    }

    tree->root->color = RB_BLACK;
}

/* ===========================================================================
 * Deletion Fix-Up
 * =========================================================================== */

static void rb_delete_fixup(rb_tree_t *tree, rb_node_t *node,
                            rb_node_t *parent)
{
    rb_node_t *sibling;

    while (node != tree->root && rb_is_black(node)) {
        if (node == parent->left) {
            sibling = parent->right;

            if (rb_is_red(sibling)) {
                /* Case 1: Sibling is red */
                sibling->color = RB_BLACK;
                parent->color = RB_RED;
                rb_rotate_left(tree, parent);
                sibling = parent->right;
            }

            if (rb_is_black(sibling->left) && rb_is_black(sibling->right)) {
                /* Case 2: Both nephews are black */
                sibling->color = RB_RED;
                node = parent;
                parent = node->parent;
            } else {
                if (rb_is_black(sibling->right)) {
                    /* Case 3: Right nephew is black */
                    if (sibling->left)
                        sibling->left->color = RB_BLACK;
                    sibling->color = RB_RED;
                    rb_rotate_right(tree, sibling);
                    sibling = parent->right;
                }
                /* Case 4: Right nephew is red */
                sibling->color = parent->color;
                parent->color = RB_BLACK;
                if (sibling->right)
                    sibling->right->color = RB_BLACK;
                rb_rotate_left(tree, parent);
                node = tree->root;
                break;
            }
        } else {
            /* Mirror cases for right child */
            sibling = parent->left;

            if (rb_is_red(sibling)) {
                sibling->color = RB_BLACK;
                parent->color = RB_RED;
                rb_rotate_right(tree, parent);
                sibling = parent->left;
            }

            if (rb_is_black(sibling->right) && rb_is_black(sibling->left)) {
                sibling->color = RB_RED;
                node = parent;
                parent = node->parent;
            } else {
                if (rb_is_black(sibling->left)) {
                    if (sibling->right)
                        sibling->right->color = RB_BLACK;
                    sibling->color = RB_RED;
                    rb_rotate_left(tree, sibling);
                    sibling = parent->left;
                }
                sibling->color = parent->color;
                parent->color = RB_BLACK;
                if (sibling->left)
                    sibling->left->color = RB_BLACK;
                rb_rotate_right(tree, parent);
                node = tree->root;
                break;
            }
        }
    }

    if (node)
        node->color = RB_BLACK;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * rbtree_init - Initialize a red-black tree
 * @tree: Tree to initialize
 * @compare: Optional comparison function (NULL for default uint64 compare)
 */
void rbtree_init(rb_tree_t *tree, int (*compare)(uint64_t, uint64_t))
{
    tree->root = NULL;
    tree->count = 0;
    tree->compare = compare ? compare : rb_default_compare;
}

/**
 * rbtree_insert - Insert a node into the tree
 * @tree: Target tree
 * @node: Node to insert (caller-allocated)
 *
 * Returns 0 on success, -1 if a node with the same key exists.
 */
int rbtree_insert(rb_tree_t *tree, rb_node_t *node)
{
    rb_node_t *current = tree->root;
    rb_node_t *parent = NULL;
    int cmp;

    /* BST insertion: find the correct position */
    while (current) {
        parent = current;
        cmp = tree->compare(node->key, current->key);

        if (cmp < 0)
            current = current->left;
        else if (cmp > 0)
            current = current->right;
        else
            return -1; /* Duplicate key */
    }

    /* Link node to parent */
    node->parent = parent;
    node->left = NULL;
    node->right = NULL;
    node->color = RB_RED;

    if (!parent)
        tree->root = node;
    else if (tree->compare(node->key, parent->key) < 0)
        parent->left = node;
    else
        parent->right = node;

    tree->count++;

    /* Fix red-black properties */
    rb_insert_fixup(tree, node);

    return 0;
}

/**
 * rbtree_find - Look up a node by key
 * @tree: Tree to search
 * @key: Key to find
 *
 * Returns the matching node, or NULL if not found.
 */
rb_node_t *rbtree_find(rb_tree_t *tree, uint64_t key)
{
    rb_node_t *current = tree->root;

    while (current) {
        int cmp = tree->compare(key, current->key);

        if (cmp < 0)
            current = current->left;
        else if (cmp > 0)
            current = current->right;
        else
            return current;
    }

    return NULL;
}

/**
 * rbtree_delete - Remove a node from the tree
 * @tree: Tree to modify
 * @node: Node to remove
 *
 * The node is unlinked from the tree but not freed.
 */
void rbtree_delete(rb_tree_t *tree, rb_node_t *node)
{
    rb_node_t *child, *parent;
    rb_color_t color;

    if (node->left && node->right) {
        /* Node has two children: replace with in-order successor */
        rb_node_t *successor = node->right;
        while (successor->left)
            successor = successor->left;

        /* Copy successor's key/data into node, then delete successor */
        node->key = successor->key;
        node->data = successor->data;
        node = successor;
    }

    /* Node has at most one child */
    child = node->left ? node->left : node->right;
    parent = node->parent;
    color = node->color;

    if (child)
        child->parent = parent;

    if (!parent)
        tree->root = child;
    else if (node == parent->left)
        parent->left = child;
    else
        parent->right = child;

    tree->count--;

    /* Fix-up if we removed a black node */
    if (color == RB_BLACK && (child || parent))
        rb_delete_fixup(tree, child, parent);
}

/* ===========================================================================
 * Traversal
 * =========================================================================== */

/**
 * rbtree_min - Find the node with the smallest key
 * @tree: Tree to search
 *
 * Returns the minimum node, or NULL if tree is empty.
 */
rb_node_t *rbtree_min(rb_tree_t *tree)
{
    rb_node_t *node = tree->root;

    if (!node)
        return NULL;

    while (node->left)
        node = node->left;

    return node;
}

/**
 * rbtree_max - Find the node with the largest key
 */
rb_node_t *rbtree_max(rb_tree_t *tree)
{
    rb_node_t *node = tree->root;

    if (!node)
        return NULL;

    while (node->right)
        node = node->right;

    return node;
}

/**
 * rbtree_next - Find the in-order successor of a node
 * @node: Current node
 *
 * Returns the next node in key order, or NULL if @node is the last.
 */
rb_node_t *rbtree_next(rb_node_t *node)
{
    rb_node_t *parent;

    if (node->right) {
        node = node->right;
        while (node->left)
            node = node->left;
        return node;
    }

    parent = node->parent;
    while (parent && node == parent->right) {
        node = parent;
        parent = parent->parent;
    }

    return parent;
}

/**
 * rbtree_prev - Find the in-order predecessor of a node
 */
rb_node_t *rbtree_prev(rb_node_t *node)
{
    rb_node_t *parent;

    if (node->left) {
        node = node->left;
        while (node->right)
            node = node->right;
        return node;
    }

    parent = node->parent;
    while (parent && node == parent->left) {
        node = parent;
        parent = parent->parent;
    }

    return parent;
}

/**
 * rbtree_find_nearest - Find the node with key >= given key
 * @tree: Tree to search
 * @key: Minimum key value
 *
 * Returns the node with the smallest key >= @key, or NULL.
 */
rb_node_t *rbtree_find_nearest(rb_tree_t *tree, uint64_t key)
{
    rb_node_t *current = tree->root;
    rb_node_t *best = NULL;

    while (current) {
        int cmp = tree->compare(key, current->key);

        if (cmp <= 0) {
            best = current;
            current = current->left;
        } else {
            current = current->right;
        }
    }

    return best;
}

/**
 * rbtree_count - Get the number of nodes in the tree
 */
uint32_t rbtree_count(rb_tree_t *tree)
{
    return tree->count;
}

/**
 * rbtree_empty - Check if tree is empty
 */
bool rbtree_empty(rb_tree_t *tree)
{
    return tree->root == NULL;
}
