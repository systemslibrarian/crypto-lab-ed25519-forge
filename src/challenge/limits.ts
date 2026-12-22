/**
 * The limits of one Challenge game. They have their own file, so that the page can print
 * them without loading the curve library before it is needed.
 */

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** How many multiples of the base point a program may ask for in one game. */
export const MULTIPLY_LIMIT = 8;
