---
title: "Rule conditions"
description: ""
summary: ""
date: 2023-09-07T16:13:18+02:00
lastmod: 2023-09-07T16:13:18+02:00
draft: false
menu:
  docs:
    parent: ""
    identifier: "conditions"
weight: 250
toc: true
seo:
  title: "" # custom title (optional)
  description: "" # custom description (recommended)
  canonical: "" # custom canonical URL (optional)
  noindex: false # false (default) or true
---

The condition is the part of the rule that states under which circumstances.
the rule matches. It can contain the typical boolean operators `and`, `or`,
and `not`, and relational operators `>=`, `<=`, `<`, `>`, `==` and `!=`. Also,
the arithmetic operators (`+`, `-`, `*`, `\`, `%`) and bitwise operators (`&`,
`|`, `<<`, `>>`, `~`, `^`) can be used on numerical expressions.

Pattern identifiers are used in conditions, acting as boolean variables whose
value depends on the presence of the associated pattern in the scanned data.
If the pattern is found in the data, the corresponding variable will be `true`,
and `false` if otherwise.

```yara
rule Example {
    strings:
        $a = "text1"
        $b = "text2"
        $c = "text3"
        $d = "text4"
    condition:
        ($a or $b) and ($c or $d)
}
```

## Operators

The following table lists the precedence and associativity of all operators. The
table is sorted in descending precedence order. When parsing an expression,
operators with the highest precedence will be bound tighter (as if by
parentheses) to its arguments than any operator with a lower precedence. For
example, the expressions `1 << a & b` is parsed as `(1 << a) & b`

Operators that have the same precedence are bound to their arguments in the
direction of their associativity.

| Precedence | Operator      | Description                             | Associativity |
|------------|---------------|-----------------------------------------|---------------|
| 13         | `[]`          | Array subscripting                      | Left-to-right |
| 13         | `.`           | Struct member access                    | Left-to-right |
| 12         | `-`           | Unary minus                             | Right-to-left |
| 12         | `~`           | Bitwise not                             | Right-to-left |
| 11         | `*`           | Multiplication                          | Left-to-right |
| 11         | `\`           | Division                                | Left-to-right |
| 11         | `%`           | Remainder                               | Left-to-right |
| 10         | `+`           | Addition                                | Left-to-right |
| 10         | `-`           | Subtraction                             | Left-to-right |
| 9          | `<<`          | Bitwise shift-left                      | Left-to-right |
| 9          | `>>`          | Bitwise shift-right                     | Left-to-right |
| 8          | `&`           | Bitwise and                             | Left-to-right |
| 7          | `^`           | Bitwise xor                             | Left-to-right |
| 6          | `\|`          | Bitwise or                              | Left-to-right |
| 5          | `<`           | Less than                               | Left-to-right |
| 5          | `<=`          | Less than or equal to                   | Left-to-right |
| 5          | `>`           | Greater than                            | Left-to-right |
| 5          | `>=`          | Greater than or equal to                | Left-to-right |
| 4          | `==`          | Equal to                                | Left-to-right |
| 4          | `!=`          | Not equal to                            | Left-to-right |
| 4          | `contains`    | String contains substring               | Left-to-right |
| 4          | `icontains`   | Like `contains`, but case-insensitive   | Left-to-right |
| 4          | `startswith`  | String starts with substring            | Left-to-right |
| 4          | `istartswith` | Like `startswith`, but case-insensitive | Left-to-right |
| 4          | `endswith`    | String ends with substring              | Left-to-right |
| 4          | `iendswith`   | Like `endswith`, but case-insensitive   | Left-to-right |
| 4          | `iequals`     | Case-insensitive string comparison      | Left-to-right |
| 4          | `matches`     | String matches regular expression       | Left-to-right |
| 3          | `defined`     | Check if expression is defined          | Right-to-left |
| 3          | `not`         | Logical not                             | Right-to-left |
| 2          | `and`         | Logical and                             | Left-to-right |
| 1          | `or`          | Logical or                              | Left-to-right |


## Literals

When writing rule conditions in YARA-X, you often need to use fixed values known
as literals. YARA-X supports several types of literals, including string literals
and integer literals, which can be written in various formats.

### String literals

String literals are enclosed in double quotes ("). They represent sequences of characters
and support standard escape sequences.

##### Examples

```yara
"example"
"This is a string\nwith a newline"
"Tab:\tIndented"                                                       
"Quote: \"double quoted\""
```

| Escape sequence | Operator        |
|-----------------|-----------------|
| `\\`            | Backslash       |
| `\"`            | Double quote    |
| `\n`            | Newline         |
| `\r`            | Carriage return |
| `\t`            | Tab             |        


### Integer literals

Integer literals represent whole numbers and can be written in decimal, hexadecimal, 
or octal notation:

```yara
100        // decimal
0x1f       // hexadecimal (lowercase)
0xDEADBEEF // hexadecimal (uppercase)
0o755      // octal
```

Negative values are prefixed with minus sign (`-`):

```yara
-100
-0x2A
-0o77
```

Since YARA-X 1.5.0 underscores (`_`) are allowed within numeric literals to improve
readability:

```yara
1_000_000
0xFF_FF_FF
```

Integers are always 64-bits long, even the results of functions like `uint8`,
`uint16` and `uint32` are promoted to 64-bits. This is something you must take
into account, specially while using bitwise operators (for example, `~0x01` is
not `0xFE` but `0xFFFFFFFFFFFFFFFE`).

#### Signed and unsigned integers

By default, integers in YARA-X are **64-bit signed integers**, which can hold
values from `-9223372036854775808` (`-0x8000000000000000`) to
`9223372036854775807` (`0x7FFFFFFFFFFFFFFF`). This includes most integer
literals, `filesize`, and the results of `int8`/`int16`/`int32`/`int64`.

The values returned by `uint8`, `uint16` and `uint32` (and module fields of
type `uint32`) are never negative, but they are **promoted** to 64-bit signed
integers, because all of them fit within the positive range of a 64-bit signed
integer. This is similar to C, where integer types narrower than `int` are
promoted to `int` before operating with them, and keeps them compatible with
YARA, where all integers are 64-bit signed integers.

An integer is a **64-bit unsigned integer** (capable of holding values from `0`
to `18446744073709551615`, or `0xFFFFFFFFFFFFFFFF`) in the following cases:

* **Large integer literals** that exceed the maximum 64-bit signed value
  (`9223372036854775807` / `0x7FFFFFFFFFFFFFFF`), up to `18446744073709551615`
  (`0xFFFFFFFFFFFFFFFF`).
* **The `uint64` and `uint64be` functions**, which read 64-bit unsigned integers
  from the scanned data.
* **Module fields and functions** of type `uint64`. Notice however that the
  built-in modules don't have fields of this type. Fields like `pe.image_base`
  or `pe.number_of_exports` are signed integers, like in YARA.

These values can exceed the maximum 64-bit signed value, so they can't be
promoted to signed integers.

```yara
42                  // signed integer
0x7FFFFFFFFFFFFFFF  // signed integer (maximum signed 64-bit value)
0x8000000000000000  // unsigned integer (too large for signed 64-bit)
0xFFFFFFFFFFFFFFFF  // unsigned integer (maximum unsigned 64-bit value)
uint32(0)           // promoted to signed integer (0..4294967295 fits in signed 64-bit)
uint64(0)           // unsigned integer
```

When working with or mixing signed and unsigned integers, YARA-X applies the
following rules:

##### Comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`)

Comparisons between signed and unsigned integers are **mathematically exact**—they
compare the actual numeric values rather than their raw 64-bit bit patterns.
Because an unsigned integer is never negative, it is always greater than (and
never equal to) a negative signed integer:

```yara
0xFFFFFFFFFFFFFFFF > 0   // true (18446744073709551615 > 0)
0xFFFFFFFFFFFFFFFF > -1  // true
0xFFFFFFFFFFFFFFFF == -1 // false (never equal)
uint64(0) >= 0           // always true
```

##### Arithmetic and bitwise operations (`+`, `-`, `*`, `\`, `%`, `&`, `|`, `^`)

* The result is **unsigned** if at least one operand is unsigned. In that case
  the signed operands are interpreted as unsigned integers, which means that
  negative values wrap around (for example, `-1` is interpreted as
  `0xFFFFFFFFFFFFFFFF`, and `-2` as `0xFFFFFFFFFFFFFFFE`).
* Otherwise, the result is **signed**. This includes operations with the
  values returned by `uint8`, `uint16` and `uint32`, which are promoted to
  signed integers as explained above.

The signedness of the result depends only on the operands being signed or
unsigned, not on their values. Keep in mind that subtracting from an unsigned
integer produces an unsigned integer, which is never negative, while
subtracting from a promoted `uint8`, `uint16` or `uint32` value can produce a
negative result:

```yara
uint32(0) - 1 < 0       // true if uint32(0) returns 0 (the result is -1)
uint64(0) - 1 < 0       // always false (if uint64(0) returns 0, the result
                        // wraps around to 0xFFFFFFFFFFFFFFFF)
```

At compile time, constant expressions whose result does not fit in the result
type are rejected with an error. At runtime, operations wrap around on overflow.

```yara
uint64(0) + 1           // unsigned
uint64(0) \ uint8(1)    // unsigned
uint64(0) & 0xFF        // unsigned
uint64(0) + int64(0)    // unsigned (int64(0) is interpreted as unsigned)
uint64(0) + (-1)        // unsigned (equivalent to uint64(0) - 1)
0x8000000000000000 + 1  // unsigned (9223372036854775809)
1 + 1                   // signed (both operands are signed)
uint8(0) - 2            // signed (uint8 is promoted to a signed 64-bit integer)
0xFFFFFFFFFFFFFFFF + 1  // compile error: overflows 64-bit unsigned integer
```

While `uint64(0) + (-1)` is equivalent to `uint64(0) - 1`, in divisions and
remainders converting a negative constant to unsigned does change the result.
For instance, in `uint64(0) % -3` the `-3` is interpreted as
`18446744073709551613`. The compiler emits a
[`sign_conversion`]({{< ref "warnings.md" >}}#sign_conversion) warning in such cases, and
also for negative constants in tuples that contain unsigned integers, like
`(0xFFFFFFFFFFFFFFFF, -5)`, where the loop variable is unsigned. The same
warning is emitted for unsigned constants greater than `0x7FFFFFFFFFFFFFFF`
passed to functions that expect signed integers, as they become negative.

```yara
uint64(0) % -3          // -3 is interpreted as 18446744073709551613 (emits warning)
uint64(0) % 3           // no warning
```

##### Shift operations (`<<`, `>>`)

In shift operations, the result always has the **same signedness as the left
operand** (the value being shifted):

* Right-shifting an **unsigned** integer (`>>`) performs a *logical shift*,
  filling the most significant bits with `0`.
* Right-shifting a **signed** integer (`>>`) performs an *arithmetic shift*,
  preserving the sign bit (filling with `1` if negative, or `0` if positive).

```yara
0x8000000000000000 >> 1 // 0x4000000000000000 (unsigned logical shift: fills with 0)
(-2) >> 1               // -1 (signed arithmetic shift: preserves sign bit)
uint64(0) << 4          // unsigned (left operand is unsigned)
int64(0) << 4           // signed (left operand is signed)
```

##### Unary operators (`-`, `~`)

* **Unary minus (`-`)** always produces a **signed** integer. If applied to an
  unsigned value greater than `0x7FFFFFFFFFFFFFFF` at runtime, the result wraps
  around. However, negating a constant whose result doesn't fit in a signed
  integer is rejected at compile time with an error, and the same happens with
  negative literals smaller than `-9223372036854775808`.
* **Bitwise NOT (`~`)** inverts all 64 bits and **preserves** the signedness of
  its operand.

Because applying `-` or `~` to an unsigned integer often yields unexpected
results, the compiler emits an [`unsigned_unary_op`]({{< ref "warnings.md" >}}#unsigned_unary_op)
warning when either operator is used on an unsigned value:

```yara
-100                  // -100 (signed)
-uint64(0)            // signed, wraps around if uint64(0) > 0x7FFFFFFFFFFFFFFF (emits warning)
-(0xFFFFFFFFFFFFFFFF) // compile error: number out of range
-9223372036854775809  // compile error: invalid integer
~0x01                 // -2, or 0xFFFFFFFFFFFFFFFE (signed)
~0xFFFFFFFFFFFFFFFF   // 0 (unsigned; emits warning)
```

### Float literals

Float literals are represented in the standard notation (scientific notation is not
supported):

```yara
3.14
0.0
-273.15
```

Floats without a fractional part are still considered float literals if they include
a decimal point:

```yara
42.0   // float
42     // integer
```

Since YARA-X 1.5.0 float literals can also include underscores for better readability:

```yara
1_000.0
2_500_000.5
```

## Counting pattern occurrences

Sometimes we need to know not only if a certain pattern is present or not, but
how many times the pattern appears in the data. The number of occurrences of
each pattern is represented by a variable whose name is the pattern identifier
but with a `#` character in place of the `$` character. For example:

```yara
rule CountExample {
    strings:
        $a = "dummy1"
        $b = "dummy2"
    condition:
        #a == 6 and #b > 10
}
```

The rule above rule matches if the data contains "dummy1" exactly six times,
and "dummy2" more than 10 times.

It's also possible to limit the occurrences to some offset range in the scanned
data. For instance, the condition below means that there must be exactly 2
occurrences of "dummy1" in the last 500 bytes of the data.

```
#a in (filesize-500..filesize) == 2
```

## Finding patterns at specific offsets

In most cases, when we use a pattern identifier in a condition, we want to check
if the associated pattern appears anywhere within the data. However, sometimes
we specifically need to know if the pattern is located at a particular position
in the data. In such cases, we use the `at` operator. Here's how it works:

```yara
rule AtExample {
    strings:
        $a = "dummy1"
        $b = "dummy2"
    condition:
        $a at 100 and $b at 200
}
```

In this example, `$a at 100` evaluates to true only if the pattern `$a` is found
at offset 100 in the data, and `$b` should appear at offset 200. It's important
to note that both offsets are specified in decimal format, but hexadecimal
numbers can also be used by adding the prefix `0x` before the number, similar to
the convention in the C language. Additionally, remember that the `at` operator
takes precedence over the `and` operator.

While the `at` operator allows to search for a pattern at some fixed offset in
the data, the `in` operator allows to search for the pattern within a range of
offsets.

```yara
rule InExample {
    strings:
        $a = "dummy1"
        $b = "dummy2"
    condition:
        $a in (0..100) and $b in (100..filesize)
}
```

In the example above the pattern `$a` must be found at some offset between 0 and
100, while pattern `$b` must be at some offset between 100 and the end of the
file. Again, numbers are decimal by default.

You can also get the offset of the i-th occurrence of pattern `$a` by using
`@a[i]`. The indexes are one-based, so the first occurrence would be `@a[1]`
the second one `@a[2]`, and so on. If you provide an index greater than the
number of occurrences of the pattern, the result will be a NaN (Not A Number)
value.

## Match lengths

For many regular expressions and hex patterns containing jumps, the length of
the match will vary. If you have the regular expression `/fo*/` the strings "
fo", "foo" and "fooo" can be matches, all of them with a different length.

You can use the length of the match as part of your condition by using the
character `!` in front of the pattern identifier, in a similar way you use
the `@` character for the offset. `!a[1]` is the length for the first match of
`$a`, `!a[2]` is the length for the second match, and so on. `!a` is an
abbreviated form of `!a[1]`.

## File size

Pattern identifiers are not the only variables that can appear in a condition (
in fact, rules can be defined without patterns, as will be shown below), there
are other special variables that can be used as well. One of these special
variables is `filesize`, which holds, as its name indicates, the size of
the file being scanned. The size is expressed in bytes.

```yara
rule FileSizeExample {
    condition:
        filesize > 200KB
}
```

The previous example also demonstrates the use of the `KB` postfix. This
postfix, when attached to a numerical constant, automatically multiplies the
value of the constant by 1024. The MB postfix can be used to multiply the value
by 2^20. Both postfixes can be used only with decimal constants.

## Reading data at a given offset

There are many situations in which you may want to write conditions that depend
on data stored at a certain file offset. In those situations you can use one of
the following functions to read data from the file at the given offset:

```text
int8(<offset>)
int16(<offset>)
int32(<offset>)
int64(<offset>)      (since: v1.22.0)

uint8(<offset>)
uint16(<offset>)
uint32(<offset>)
uint64(<offset>)     (since: v1.22.0)

int8be(<offset>)
int16be(<offset>)
int32be(<offset>)
int64be(<offset>)    (since: v1.22.0)

uint8be(<offset>)
uint16be(<offset>)
uint32be(<offset>)
uint64be(<offset>)   (since: v1.22.0)

float32(<offset>)
float64(<offset>)

float32be(<offset>)
float64be(<offset>)
```

The `intXX` functions read 8, 16, 32 and 64 bits signed integers from the given
offset, while functions `uintXX` read 8, 16, 32 and 64 bits unsigned integers.
The result of `uint64` is an unsigned integer (see
[Signed and unsigned integers](#signed-and-unsigned-integers)), so values
greater than `0x7FFFFFFFFFFFFFFF` are never negative. IEEE 754 floating
point numbers are read using `floatXX`. The order in which multiple bytes are
read defaults to little-endian. If you want to read a big-endian number use the
corresponding function ending in `be`. The offset parameter can be any
expression returning an unsigned integer, including the return value of one the
`uintXX` functions. Let's see a rule to distinguish PE files:

```yara
rule IsPE {
    condition:
        // MZ signature at offset 0 and ...
        uint16(0) == 0x5A4D and
        // ... PE signature at offset stored in MZ header at 0x3C
        uint32(uint32(0x3C)) == 0x00004550
}
```

## Sets of patterns

There are circumstances in which it is necessary to express that the data should
contain a certain number patterns from a given set. None of the patterns in the
set are required to be present, but at least some of them should be. In these
situations the `of` operator can be used.

```yara
rule OfExample1 {
    strings:
        $a = "dummy1"
        $b = "dummy2"
        $c = "dummy3"
    condition:
        2 of ($a, $b, $c)
}
```

This rule requires that at least two of the patterns in the set `($a, $b, $c)`
must be present in the data, but it does not matter which two. Of course, when
using this operator, the number before the `of` keyword must be less than or
equal to the number of patterns in the set.

The elements of the set can be explicitly enumerated like in the previous
example, or can be specified by using wildcards. For example:

```yara
rule OfExample2{
    strings:
        $foo1 = "foo1"
        $foo2 = "foo2"
        $foo3 = "foo3"
    condition:
        2 of ($foo*)  // equivalent to 2 of ($foo1,$foo2,$foo3)
}

rule OfExample3 {
    strings:
        $foo1 = "foo1"
        $foo2 = "foo2"
        $bar1 = "bar1"
        $bar2 = "bar2"
    condition:
        3 of ($foo*, $bar1, $bar2)
}
```

You can even use `($*)` to refer to all the patterns in your rule, or write the
equivalent keyword `them` for more legibility.

```yara
rule OfExample4 {
    strings:
        $a = "dummy1"
        $b = "dummy2"
        $c = "dummy3"
    condition:
        1 of them // equivalent to 1 of ($*)
}
```

In all the examples above, the number of patterns have been specified by a
numeric constant, but any expression returning a numeric value can be used. The
keywords `any`, `all` and `none` can be used as well.

```yara
all of them       // all patterns in the rule
any of them       // any patterns in the rule
all of ($a*)      // all patterns whose identifier starts by $a
any of ($a,$b,$c) // any of $a, $b or $c
1 of ($*)         // same that "any of them"
none of ($b*)     // none of the set of patterns that start with "$b"
```

{{< callout title="Warning">}}

Using `0 of them` is an ambiguous part of the language which should be avoided
in favor of `none of them`. To grasp this, let's consider the meaning
of `2 of them`, which is true if two or more of the patterns match.
Historically, `0 of them` followed this principle and would evaluate to true if
at least one of the patterns matched. This ambiguity was resolved in YARA 4.3.0
by making `0 of them` evaluate to true if exactly zero patterns match. To
enhance clarity and avoid confusion, it's recommended to use `none` instead of
`0`. This way it's easier to reason about the meaning of the statement.

{{< /callout >}}

It's also possible to search for a set of patterns in an offset range, like
this:

```yara
all of ($a*) in (filesize-500..filesize)
any of ($a*, $b*) in (1000..2000)
```

Or in a specific offset, like this:

```yara
any of ($a*) at 0
```

The `of` operator also accepts a list of boolean expressions instead of a set of
patterns. In that case the quantifier indicates how many of the expressions must
be true:

```yara
import "pe"

rule OfExpressions {
    strings:
        $a = "dummy1"
        $b = "dummy2"
    condition:
        2 of ($a and $b, filesize < 100KB, pe.is_pe)
}
```

This is not supported by YARA 4.x, see
[Differences with YARA]({{< ref "differences.md" >}}#of-statement-accepts-tuples-of-boolean-expressions).

### Patterns close to each other

Sometimes it is not enough that the patterns appear in the scanned data, they
must also be close to each other. This is common when scanning large inputs
that contain many unrelated pieces of data, like memory dumps, where the
patterns of a rule may all appear, but far away from each other. The `within`
operator requires the matches to be close:

```yara
all of them within 4KB        // all patterns match within 4KB of each other
2 of ($a, $b, $c) within 100  // at least two of them, within 100 bytes
50% of ($s*) within 1MB
```

`<quantifier> of <patterns> within <distance>` is true if there is a group
of matches whose starting offsets are at most `<distance>` bytes apart, and
that contains matches of at least as many different patterns as the
quantifier requires. Several matches of the same pattern count as one. In
`all of them within 4KB`, for example, the first match in the group and the
last one start at most 4096 bytes apart.

The distance is any integer expression, and it can't be negative. As `within`
relates the matches of different patterns, it only makes sense when the
quantifier requires two or more patterns: `any of them within 100` is the
same as `any of them`, and the compiler warns about it.

`within` uses every match of the patterns in the set, so, like patterns used
with `@` or `!`, they aren't limited to their first match in fast scan mode.
It sees only the matches that the scanner recorded, at most
`max_matches_per_pattern` per pattern (1,000,000 by default). In very large
inputs a common pattern can reach this limit, and then a group of matches
that needs one of its later matches isn't found. The limit can be raised with
`yr scan --max-matches-per-pattern` or `Scanner::max_matches_per_pattern`.

{{< callout title="Note">}}

`within` is a YARA-X extension, rules that use it can't be compiled by YARA.

{{< /callout >}}

## Applying the same condition to many patterns

There is another operator very similar to `of` but even more powerful,
the `for..of` operator. The syntax is:

```yara
for <quantifier> of <pattern_set> : ( <boolean_expression> )
```

And it means: from those patterns in `<pattern_set>`, at least `<quantifier>` of
them must satisfy `<boolean_expression>`. In other words: `<boolean_expression>`
is evaluated for every pattern in `<pattern_set>` and there must be at
least `<quantifier>` of them returning true.

Of course, `<boolean_expression>` can be any boolean expression accepted in the
condition section of a rule, except for one important detail: here you can (and
should) use a dollar sign (`$`) as a place-holder for the pattern being
evaluated.

Take a look at the following expression:

```yara
for any of ($a, $b, $c) : ( $ at pe.entry_point  )
```

The `$` symbol in the boolean expression is not tied to any particular pattern,
it will be `$a`, and then `$b`, and then `$c` in the three successive
evaluations of the expression.

Maybe you already realised that the `of` operator is a special case
of `for..of`. The following expressions are the same:

```yara
any of ($a, $b, $c)
```

```yara
for any of ($a, $b, $c) : ( $ )
```

You can also employ the symbols `#`, `@`, and `!` to make reference to the
number of occurrences, the first offset, and the length of each pattern
respectively.

```yara
for all of them : ( # > 3 )
```

```yara
for all of ($a*) : ( @ > @b )
```

## Anonymous patterns

When using the `of` and `for..of` operators followed by `them`, the identifier
assigned to each pattern in the rule is usually superfluous. As we are not
referencing any pattern individually we do not need to provide a unique
identifier for each of them. In those situations you can declare anonymous
patterns with identifiers consisting only of the `$` character, as in the
following example:

```yara
rule AnonymousStrings {
    strings:
        $ = "dummy1"
        $ = "dummy2"
    condition:
        1 of them
}
```

## Iterating over pattern occurrences

As seen in [Finding patterns at specific
offsets](#finding-patterns-at-specific-offsets), the offsets where a given
patternst appears can be accessed by using the syntax: `@a[i]`, where `i` is
an index indicating which occurrence of the pattern `$a` you are referring to.
(`@a[1]`, `@a[2]`,...). Sometimes you will need to iterate over some of these
offsets and guarantee they satisfy a given condition. In such cases you can use
the `for..in` syntax, for example:

```yara
rule Occurrences {
    strings:
        $a = "dummy1"
        $b = "dummy2"
    condition:
        for all i in (1,2,3) : ( @a[i] + 10 == @b[i] )
}
```

The previous rule says that the first occurrence of `$b` should be 10 bytes
after
the first occurrence of `$a`, and the same should happen with the second and
third
occurrences of the two patterns.

The same condition could be written also as:

`for all i in (1..3) : ( @a[i] + 10 == @b[i] )`

Notice that we’re using a range `(1..3)` instead of enumerating the index values
`(1,2,3)`. Of course, we’re not forced to use constants to specify range
boundaries, we can use expressions as well, as in the following example:

`for all i in (1..#a) : ( @a[i] < 100 )`

In this case we’re iterating over every occurrence of `$a` (remember that `#a`
represents the number of occurrences of `$a`). This rule is specifying that
every occurrence of `$a` should be within the first 100 bytes of the file.

In case you want to express that only some occurrences of the pattern should
satisfy your condition, the same logic seen in the `for..of` operator applies
here:

`for any i in (1..#a) : ( @a[i] < 100 )`

`for 2 i in (1..#a) : ( @a[i] < 100 )`

The `for..in` operator is similar to `for..of`, but the latter iterates over a
set of patterns, while the former iterates over ranges, enumerations, arrays
and dictionaries.

For example, this rule iterates over the `pe.sections` array, looking for
sections that contain the pattern:

```yara
import "pe"

rule PatternInSection {
    strings:
        $a = "dummy1"
    condition:
        for any section in pe.sections : (
            $a in (
                section.raw_data_offset..
                section.raw_data_offset + section.raw_data_size - 1
            )
        )
}
```

With dictionaries you must use two variables, one for the key and another one
for the value:

```yara
import "pe"

rule VersionInfo {
    condition:
        for any key, value in pe.version_info : (
            key == "CompanyName" and value contains "Microsoft"
        )
}
```

## Built-in `.len()` method

YARA-X provides a `.len()` method that can be called on strings, arrays and
dictionaries. It returns an integer representing the size of the value it is
called on:

- On **strings**, `.len()` returns the number of bytes in the string.
- On **arrays**, `.len()` returns the number of elements.
- On **dictionaries** (maps), `.len()` returns the number of entries.

```yara
import "some_module"

rule LenExample {
    condition:
        some_module.some_string.len() > 0 and
        some_module.some_array.len() >= 3 and
        some_module.some_dict.len() == 1
}
```

{{< callout title="Notice">}}

The `.len()` method is not the same as the `string.length()` function from the
[string module]({{< ref "string.md" >}}). The `.len()` method is a built-in that
can be called directly on any string, array or dictionary value, while
`string.length()` is a function in the `string` module that takes a string
argument.

{{< /callout >}}

## The "with" statement

YARA-X now supports the `with` statement defined by [RFC](https://github.com/VirusTotal/yara/discussions/1783), which allows you to define identifiers
that hold the result of an expression. Each identifier is local and is
valid only within the `with` statement. The syntax is: 

```yara
with 
    <identifier> = <expression> [,<identifier> = <expression>]* : 
    (
        <boolean expression>
    )
```

For example:

```yara
rule WithExample {
    condition:
        with
            first = foo.bar[0],
            last = foo.bar[num_of_items - 1] : (
                first.text == last.text
            )
}
```

Using the `with` identifier outside of a `with` statement is not allowed.
Something like:
    
```yara
rule WithExample {
    condition:
        with
            first = foo.bar[0],
            last = foo.bar[num_of_items - 1] : (
                first.text == last.text
            )
        or last.text != first.text
}    
```

is syntactically valid but it will raise a compilation error.

Another usage of the `with` statement could be to avoid repeating the same
expression multiple times in the condition. Something like:

```yara
pe.sections[0].name == ".text" and
pe.sections[0].characteristics == 0xC0000000 and
pe.sections[0].raw_data_size == 0x2000 and
pe.sections[0].raw_data_offset == 0x1000 and
pe.sections[pe.number_of_sections - 1].name == ".tls" and
pe.sections[pe.number_of_sections - 1].characteristics == 0xC0000000 and
pe.sections[pe.number_of_sections - 1].raw_data_size == 0x1000 and
pe.sections[pe.number_of_sections - 1].raw_data_offset == 0x4000
```

can be rewritten as:

```yara
with 
    fs = pe.sections[0], 
    ls = pe.sections[pe.number_of_sections - 1] : (
        fs.name == ".text" and
        fs.characteristics == 0xC0000000 and
        fs.raw_data_size == 0x2000 and
        fs.raw_data_offset == 0x1000 and
        ls.name == ".tls" and
        ls.characteristics == 0xC0000000 and
        ls.raw_data_size == 0x1000 and
        ls.raw_data_offset == 0x4000
    )
```

Another use case is to declare a variable that is used just in "for" loops:

```yara
for all offset in (10,20,30) : (
    with val = uint64(offset) | uint64(offset + 4) | uint64(offset + 8) : (
        val == 0x10000 or 
        val == 0x20000 or 
        val == 0x40000
  )
)
```

## Referencing other rules

When writing the condition for a rule, you can also make reference to a
previously defined rule in a manner that resembles a function invocation of
traditional programming languages. In this way you can create rules that depend
on others. Let's see an example:

```yara
rule Rule1 {
    strings:
        $a = "dummy1"
    condition:
        $a
}

rule Rule2 {
    strings:
        $a = "dummy2"
    condition:
        $a and Rule1
}
```

As can be seen in the example, a file will satisfy `Rule2` only if it contains
the string `dummy2` and satisfies `Rule1`. Note that it is strictly necessary to
define the rule being invoked before the one that will make the invocation.


