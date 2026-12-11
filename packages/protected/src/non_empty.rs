//! Non-empty context values. This module is private; its documentation lives
//! on [`MaybeEmpty`] (what "empty" means) and [`NonEmpty`] (why, and how to
//! build one).

use std::borrow::Cow;

/// Structural emptiness of a value, decided **before** any encoding is applied.
///
/// A type implementing `MaybeEmpty` is one that can be *asked* whether a given
/// value is empty, not one whose values are empty: integers implement it and
/// are never empty. It is the bound [`NonEmpty::new`] checks against.
///
/// A value is empty when it carries no caller-supplied bytes:
///
/// | value | empty when |
/// |---|---|
/// | `()` | always |
/// | `str`, `String`, `[u8]`, `[u8; N]`, `Vec<u8>` | `len() == 0` |
/// | `Cow<T>` | its referent is empty |
/// | integers | never — a number is caller information |
/// | `Option<T>` | `None`, or `Some(t)` with `t` empty |
/// | `(A, B)` | **both** components empty |
///
/// A composite is empty only when it contributes nothing: `("", "email")`
/// still separates from `("", "id")`, so it is not empty, whereas `("", "")`,
/// `Some("")` and `Some(None)` are. This is the definition a downstream crate
/// would otherwise have to reconstruct by parsing the encoded bytes.
///
/// [`NonEmpty<T>`] deliberately does **not** implement `MaybeEmpty`, so
/// [`NonEmpty::new`] checks a composite as a whole
/// (`NonEmpty::new(("tenant", "email"))`), never a proven part nested inside
/// a larger value — that would force the outer check to be re-derived anyway.
/// Extending a proven value is [`NonEmpty::with`]'s job, and it checks
/// nothing, so its tail needs no `MaybeEmpty` impl at all.
///
/// Because the check runs before encoding, *already-encoded* contexts (an
/// encoded `Context`) do not implement `MaybeEmpty` either: framing makes
/// their bytes non-empty even when built from an empty value, so an encoded
/// byte check would certify exactly the degenerate case `NonEmpty` exists to
/// exclude. Check the value on its way *into* vitaminc, before it is framed.
///
/// Implement this for your own context types so they can be wrapped in
/// [`NonEmpty`].
pub trait MaybeEmpty {
    /// Returns `true` if this value carries no caller-supplied bytes.
    fn is_empty(&self) -> bool;
}

impl MaybeEmpty for () {
    fn is_empty(&self) -> bool {
        true
    }
}

impl MaybeEmpty for str {
    fn is_empty(&self) -> bool {
        str::is_empty(self)
    }
}

impl MaybeEmpty for String {
    fn is_empty(&self) -> bool {
        String::is_empty(self)
    }
}

impl MaybeEmpty for [u8] {
    fn is_empty(&self) -> bool {
        <[u8]>::is_empty(self)
    }
}

impl<const N: usize> MaybeEmpty for [u8; N] {
    fn is_empty(&self) -> bool {
        N == 0
    }
}

impl MaybeEmpty for Vec<u8> {
    fn is_empty(&self) -> bool {
        Vec::is_empty(self)
    }
}

/// A `Cow` is as empty as its referent, whichever side it holds.
impl<T> MaybeEmpty for Cow<'_, T>
where
    T: MaybeEmpty + ToOwned + ?Sized,
{
    fn is_empty(&self) -> bool {
        T::is_empty(self.as_ref())
    }
}

impl<T> MaybeEmpty for &T
where
    T: MaybeEmpty + ?Sized,
{
    fn is_empty(&self) -> bool {
        T::is_empty(self)
    }
}

macro_rules! never_empty {
    ($($ty:ty),+ $(,)?) => {$(
        /// An integer is caller information, so it is never empty.
        impl MaybeEmpty for $ty {
            fn is_empty(&self) -> bool {
                false
            }
        }

        /// An integer is never empty, so it converts without a check —
        /// `NonEmpty::from(7u64)` or `7u64.into()` — where a string would
        /// need [`NonEmpty::new`] or [`nonempty!`](crate::nonempty).
        impl From<$ty> for NonEmpty<$ty> {
            fn from(value: $ty) -> Self {
                NonEmpty(value)
            }
        }

        /// An integer is never empty, so it converts with no check.
        impl IntoNonEmpty for $ty {
            type Value = $ty;

            fn into_non_empty(self) -> NonEmpty<$ty> {
                NonEmpty::from(self)
            }
        }
    )+};
}

never_empty!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

/// `None` is empty; `Some(value)` is as empty as `value`.
impl<T> MaybeEmpty for Option<T>
where
    T: MaybeEmpty,
{
    fn is_empty(&self) -> bool {
        match self {
            Some(value) => value.is_empty(),
            None => true,
        }
    }
}

/// A pair is empty only when **both** components are: a composite that still
/// contributes caller bytes on either side is not the degenerate case.
impl<A, B> MaybeEmpty for (A, B)
where
    A: MaybeEmpty,
    B: MaybeEmpty,
{
    fn is_empty(&self) -> bool {
        self.0.is_empty() && self.1.is_empty()
    }
}

/// The error returned when a value that must carry caller-supplied data
/// turned out to be [empty](MaybeEmpty).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("context value carries no caller-supplied data")]
pub struct EmptyError;

/// A context value proven to carry caller-supplied bytes.
///
/// An AEAD associated-data value and a PRF context can both legitimately be
/// empty. For some callers, though, an empty context is a security bug rather
/// than a degenerate case: when one value domain-separates every primitive a
/// field uses, an empty one collapses that separation — equal plaintexts in
/// different fields derive identical index terms, every field shares one
/// derived key, and ciphertexts become transplantable between fields.
///
/// `NonEmpty` lets such a caller *demand* non-emptiness in a bound, without
/// forcing the invariant on anyone who wants an empty context. It follows the
/// `NonZero` pattern: the check ([`MaybeEmpty`]) happens exactly once, at
/// construction, and after that the type carries the invariant, so an API can
/// take a `NonEmpty<C>` instead of re-checking on every use.
///
/// `NonEmpty<T>` is transparent to the vitaminc context traits: wrapping a
/// value changes nothing about how it is encoded, only what the type promises.
///
/// It is transparent to `Debug` too: unlike [`Protected`](crate::Protected),
/// it does not redact, so `{:?}` prints the inner value verbatim. Context
/// values are normally public identifiers (`"users/email"`), which is why this
/// is the default — but if a context is derived from sensitive data, wrap it
/// in a redacting type before proving it non-empty, not after.
///
/// # Building one
///
/// The rule is: checked once where the type cannot prove non-emptiness,
/// converted freely where it can.
///
/// - **Literals** are checked at compile time with
///   [`nonempty!`](crate::nonempty); an empty one fails to compile.
/// - **Dynamic values** are checked at runtime, once, with [`NonEmpty::new`].
/// - **Integers** are never empty, so `From` converts them with no check:
///   `NonEmpty::from(7u64)`, `7u64.into()`.
/// - **A proven value** is extended with [`NonEmpty::with`], which pairs it
///   with a tail and checks nothing, because the head already carries bytes.
/// - **An integer or a proven value**, in one bound: a function that accepts
///   either takes `V: IntoNonEmpty` and calls
///   [`into_non_empty`](IntoNonEmpty::into_non_empty).
///
/// There is no implicit conversion from a string or byte slice: `""` and
/// `"users/email"` are the same type, so an API accepting a bare `&str`
/// could only downgrade to a runtime check while appearing to promise more.
/// An API that requires the invariant therefore takes `NonEmpty<C>` itself,
/// and the call site states which path it is on:
///
/// ```rust
/// use vitaminc_protected::{nonempty, EmptyError, NonEmpty};
///
/// fn bind<C>(context: NonEmpty<C>) -> NonEmpty<C> {
///     context
/// }
///
/// // A literal: proven non-empty at compile time, no runtime check.
/// assert_eq!(bind(nonempty!("users/email")).get(), &"users/email");
///
/// // A dynamic value: checked structurally, once, at construction.
/// let field = String::from("users/email");
/// assert_eq!(bind(NonEmpty::new(field)?).get(), "users/email");
///
/// // An integer: never empty, so no check at all.
/// assert_eq!(bind(NonEmpty::from(7u64)).get(), &7u64);
///
/// // A proven head extended with a call-site value: no second check.
/// assert_eq!(bind(nonempty!("users/email").with(42u64)).get(), &("users/email", 42u64));
///
/// // Nesting carries the invariant through.
/// assert!(NonEmpty::new(("users", Some("email"))).is_ok());
/// assert_eq!(NonEmpty::new(("", None::<&str>)).unwrap_err(), EmptyError);
/// # Ok::<(), EmptyError>(())
/// ```
///
/// # Examples
///
/// ```rust
/// use vitaminc_protected::{nonempty, EmptyError, NonEmpty};
///
/// // Runtime-checked, for dynamic values.
/// let field = String::from("users/email");
/// let context = NonEmpty::new(field)?;
/// assert_eq!(context.get(), "users/email");
///
/// assert_eq!(NonEmpty::new(String::new()).unwrap_err(), EmptyError);
///
/// // Compile-time-checked, for literals: `nonempty!("")` does not compile.
/// let context: NonEmpty<&'static str> = nonempty!("users/email");
/// assert_eq!(context.into_inner(), "users/email");
/// # Ok::<(), EmptyError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NonEmpty<T>(T);

impl<T> NonEmpty<T>
where
    T: MaybeEmpty,
{
    /// Wraps `value`, checking once that it is not [empty](MaybeEmpty).
    ///
    /// # Errors
    ///
    /// Returns [`EmptyError`] if `value.is_empty()`.
    #[must_use = "the proof lives in the returned value"]
    pub fn new(value: T) -> Result<Self, EmptyError> {
        if value.is_empty() {
            Err(EmptyError)
        } else {
            Ok(Self(value))
        }
    }
}

impl<T> NonEmpty<T> {
    /// Consumes the wrapper, returning the inner value.
    pub fn into_inner(self) -> T {
        self.0
    }

    /// Borrows the inner value.
    pub fn get(&self) -> &T {
        &self.0
    }

    /// Pairs this proven value with `tail`, keeping the proof and checking
    /// nothing: a pair is [empty](MaybeEmpty) only when **both** halves are, so
    /// a head that carries caller bytes makes the pair carry them whatever
    /// the tail is — `()` or `""` included. This is how a fixed context is
    /// extended with a value known only at the call site, a record id say,
    /// without giving up the invariant the head already proved:
    ///
    /// ```rust
    /// use vitaminc_protected::{nonempty, NonEmpty};
    ///
    /// let column = nonempty!("users/email");
    /// let row: NonEmpty<(&str, u64)> = column.with(42u64);
    /// assert_eq!(row.get(), &("users/email", 42u64));
    /// ```
    ///
    /// Neither side is bounded. The head needs no `MaybeEmpty` because it is
    /// already proven, so a generic `NonEmpty<C>` extends without `C:
    /// MaybeEmpty` leaking into the caller's bounds; the tail needs none
    /// because nothing is evaluated on it. Any type is a valid tail: a
    /// downstream context type with no `MaybeEmpty` impl, an already-encoded
    /// `Context`, even another `NonEmpty`. The pair frames it
    /// once, as the tuple would.
    ///
    /// ```rust
    /// use vitaminc_protected::{nonempty, NonEmpty};
    ///
    /// struct RecordId(u64); // implements nothing from this crate
    ///
    /// let row: NonEmpty<(&str, RecordId)> = nonempty!("users/email").with(RecordId(7));
    /// assert_eq!(row.get().1 .0, 7);
    /// ```
    ///
    /// The pair encodes exactly as the bare `(T, U)` would (`NonEmpty` is
    /// transparent to the context traits), so `nonempty!("users/email")
    /// .with(42u64)` encodes to the same bytes as `("users/email", 42u64)`.
    /// Chaining nests to the **left**: `a.with(b).with(c)` is `((a, b), c)`,
    /// which encodes differently from `(a, (b, c))`. To match an existing
    /// tuple layout, pass the whole tail at once: `a.with((b, c))`. For a
    /// layout with the fixed part on the *right*, build the tuple and prove it
    /// with [`NonEmpty::new`]; `with` only extends rightwards.
    ///
    /// Three things the tail does **not** get from the head:
    ///
    /// - It is not checked. If an empty tail would be a bug in your domain, an
    ///   id that must be present say, validate it before pairing; integer ids
    ///   need no validation because they are never empty.
    /// - An empty tail does not vanish: `head.with(())` is still a pair and is
    ///   framed as one, so it does not encode to the same bytes as `head`
    ///   alone. Do not use an empty tail to mean "absent" — in AEAD `()`, `""`
    ///   and an empty `Vec<u8>` all frame to the same zero bytes.
    /// - Its type is not authenticated in AEAD: integers encode as raw
    ///   little-endian bytes with no tag, so `with(42u64)` and `with(42i64)`
    ///   produce the same AAD. See the integer note on `IntoAad`.
    #[must_use = "`with` returns the extended context and leaves the receiver unchanged"]
    pub fn with<U>(self, tail: U) -> NonEmpty<(T, U)> {
        NonEmpty((self.0, tail))
    }
}

/// A value that is never empty.
/// The value converts to a [`NonEmpty`] with no check.
///
/// Use `IntoNonEmpty` as a bound when a function accepts either an integer or
/// a value that is already a [`NonEmpty`].
/// The bound `V: Into<NonEmpty<T>>` needs a second type parameter, `T`.
/// An `impl` block cannot declare `T` when `T` appears only in that bound.
/// `IntoNonEmpty` names the inner type as [`Value`](IntoNonEmpty::Value).
/// One type parameter is then enough.
///
/// These types implement it:
///
/// - [`NonEmpty<T>`](NonEmpty). A proof converts to itself.
/// - Every integer type from `u8` to `u128` and from `i8` to `i128`.
///   An integer converts to a `NonEmpty` of the same type.
///
/// A string or a byte slice does not implement it, because it can be empty.
/// Prove such a value first: use [`nonempty!`](crate::nonempty) for a literal,
/// or [`NonEmpty::new`] for a value known only at run time.
///
/// You can implement `IntoNonEmpty` for your own type when every value of the
/// type converts with no check that can fail.
/// For example, a type that contains a `NonEmpty` can return it.
/// An implementation can only get a `NonEmpty` in the ways that [`NonEmpty`]
/// lists.
/// So an implementation cannot skip the check that a string or a byte slice
/// needs.
///
/// # Examples
///
/// ```rust
/// use vitaminc_protected::{nonempty, IntoNonEmpty, NonEmpty};
///
/// fn bind<V>(value: V) -> NonEmpty<V::Value>
/// where
///     V: IntoNonEmpty,
/// {
///     value.into_non_empty()
/// }
///
/// // An integer is never empty, zero included.
/// assert_eq!(bind(0u64).get(), &0u64);
/// assert_eq!(bind(-7i32).get(), &-7i32);
///
/// // A proven value converts to itself.
/// assert_eq!(bind(nonempty!("acme")).get(), &"acme");
/// ```
///
/// A plain `&str` does not convert, because it can be empty:
///
/// ```rust,compile_fail
/// use vitaminc_protected::{IntoNonEmpty, NonEmpty};
///
/// fn bind<V>(value: V) -> NonEmpty<V::Value>
/// where
///     V: IntoNonEmpty,
/// {
///     value.into_non_empty()
/// }
///
/// let context = bind("acme");
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` can be empty",
    label = "this value can be empty, so it does not convert to a `NonEmpty` with no check",
    note = "an integer is never empty, so it converts with no check",
    note = "prove that another value is not empty first: `nonempty!(\"acme\")` for a literal, or `NonEmpty::new(value)` for a value known only at run time"
)]
pub trait IntoNonEmpty {
    /// The type of the value inside the [`NonEmpty`].
    type Value;

    /// This value, as a [`NonEmpty`].
    fn into_non_empty(self) -> NonEmpty<Self::Value>;
}

/// A proof converts to itself.
impl<T> IntoNonEmpty for NonEmpty<T> {
    type Value = T;

    fn into_non_empty(self) -> NonEmpty<T> {
        self
    }
}

impl NonEmpty<&'static str> {
    /// Wraps a static string, checking at compile time when evaluated in a
    /// `const` context. Prefer [`nonempty!`](crate::nonempty), which does
    /// that for you.
    ///
    /// # Panics
    ///
    /// Panics if `value` is empty. In the initialiser of a `const` item that
    /// panic is a compile error, which is the point.
    /// At runtime it is a real panic, so use [`NonEmpty::new`] for values that
    /// are not literals.
    #[must_use = "the proof lives in the returned value"]
    pub const fn from_static(value: &'static str) -> Self {
        assert!(!value.is_empty(), "a non-empty context cannot be empty");
        Self(value)
    }
}

impl NonEmpty<&'static [u8]> {
    /// Wraps a static byte string, checking at compile time when evaluated in
    /// a `const` context. Prefer [`nonempty_bytes!`](crate::nonempty_bytes),
    /// which does that for you.
    ///
    /// # Panics
    ///
    /// Panics if `value` is empty. In the initialiser of a `const` item that
    /// panic is a compile error, which is the point.
    /// At runtime it is a real panic, so use [`NonEmpty::new`] for values that
    /// are not literals.
    #[must_use = "the proof lives in the returned value"]
    pub const fn from_static_bytes(value: &'static [u8]) -> Self {
        assert!(!value.is_empty(), "a non-empty context cannot be empty");
        Self(value)
    }
}

/// A [`NonEmpty<&'static str>`](NonEmpty) checked at compile time.
///
/// Expands to a `const` item, so an empty value fails to compile rather
/// than panicking at runtime. (A `const { … }` block would not do: its
/// evaluation is deferred to codegen, so `cargo check` — and any tool built
/// on it — would not report the error.)
///
/// Any `&'static str` constant expression works, not just a literal: a
/// `const`, or a `concat!`/`env!` composition, stays compile-checked because
/// the check runs in the `const` item the macro expands to. For byte-string
/// contexts use [`nonempty_bytes!`](crate::nonempty_bytes).
///
/// ```rust
/// use vitaminc_protected::{nonempty, NonEmpty};
///
/// let context: NonEmpty<&'static str> = nonempty!("users/email");
/// assert_eq!(context.get(), &"users/email");
///
/// const TABLE: &str = "users";
/// let composed = nonempty!(concat!("users", "/", "email"));
/// let from_const = nonempty!(TABLE);
/// assert_eq!(composed.get(), &"users/email");
/// assert_eq!(from_const.get(), &"users");
/// ```
///
/// ```rust,compile_fail
/// let context = vitaminc_protected::nonempty!("");
/// ```
#[macro_export]
macro_rules! nonempty {
    ($value:expr) => {{
        const CONTEXT: $crate::NonEmpty<&'static str> = $crate::NonEmpty::from_static($value);
        CONTEXT
    }};
}

/// A [`NonEmpty<&'static [u8]>`](NonEmpty) checked at compile time.
///
/// The byte-string twin of [`nonempty!`](crate::nonempty) — the `Context` derivation
/// APIs are byte-oriented, so a domain tag that is naturally a
/// byte string deserves the same compile-time path as a `&str` one, instead
/// of a runtime `NonEmpty::new(b"tag".as_slice()).unwrap()`.
///
/// ```rust
/// use vitaminc_protected::{nonempty_bytes, NonEmpty};
///
/// let context: NonEmpty<&'static [u8]> = nonempty_bytes!(b"users/email");
/// assert_eq!(context.get(), &b"users/email".as_slice());
/// ```
///
/// ```rust,compile_fail
/// let context = vitaminc_protected::nonempty_bytes!(b"");
/// ```
#[macro_export]
macro_rules! nonempty_bytes {
    ($value:expr) => {{
        const CONTEXT: $crate::NonEmpty<&'static [u8]> =
            $crate::NonEmpty::from_static_bytes($value);
        CONTEXT
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use quickcheck_macros::quickcheck;

    #[test]
    fn empty_shapes_are_empty() {
        assert!(().is_empty_ctx());
        assert!("".is_empty_ctx());
        assert!(String::new().is_empty_ctx());
        assert!(b"".as_slice().is_empty_ctx());
        assert!([0u8; 0].is_empty_ctx());
        assert!(Vec::<u8>::new().is_empty_ctx());
        assert!(Cow::<[u8]>::Borrowed(&[]).is_empty_ctx());
        assert!(None::<&str>.is_empty_ctx());
        assert!(Some("").is_empty_ctx());
        assert!(("", "").is_empty_ctx());
        assert!(Some(None::<&str>).is_empty_ctx());
        assert!((None::<&str>, Some("")).is_empty_ctx());
        assert!(((), ()).is_empty_ctx());
    }

    #[test]
    fn with_pairs_unchecked_and_nests_left() {
        // The head is proven; the tail is not checked, and need not carry
        // anything — a pair is empty only when both halves are. Chaining
        // nests to the left, as the rustdoc promises.
        let head = nonempty!("users/email");
        assert_eq!(head.with(()).get(), &("users/email", ()));
        assert_eq!(head.with("").get(), &("users/email", ""));
        assert_eq!(
            head.with(String::from("acme")).with(7u32).into_inner(),
            (("users/email", String::from("acme")), 7u32)
        );
    }

    #[test]
    fn with_needs_no_bound_on_the_tail() {
        // #313: any tail, no check. A type with no `MaybeEmpty` impl, an
        // already-encoded context stand-in, and another `NonEmpty` all pass.
        // Adding `U: MaybeEmpty` to `with` would stop this compiling.
        struct Opaque;
        let head = nonempty!("users/email");
        let _: NonEmpty<(&str, Opaque)> = head.with(Opaque);
        let _: NonEmpty<(&str, NonEmpty<&str>)> = head.with(nonempty!("acme"));
    }

    #[test]
    #[allow(deprecated)]
    fn the_old_trait_name_still_resolves() {
        // `IsEmpty` is a deprecated alias for `MaybeEmpty`: 0.2.0 bounds and
        // impls keep compiling, with a warning that names the replacement.
        fn check<T: crate::IsEmpty>(value: &T) -> bool {
            crate::IsEmpty::is_empty(value)
        }
        struct Never;
        impl crate::IsEmpty for Never {
            fn is_empty(&self) -> bool {
                false
            }
        }
        assert!(check(&""));
        assert!(!check(&Never));
        assert!(NonEmpty::new(Never).is_ok());
    }

    #[test]
    fn with_needs_no_bound_on_the_head() {
        // The point of `with` for a generic consumer: a `NonEmpty<C>` can be
        // extended without `C: MaybeEmpty` leaking into the caller's bounds.
        // Adding `T: MaybeEmpty` to `with` would stop this compiling.
        fn bind_row<C>(column: NonEmpty<C>, row: u64) -> NonEmpty<(C, u64)> {
            column.with(row)
        }
        assert_eq!(
            bind_row(nonempty!("users/email"), 42).into_inner(),
            ("users/email", 42u64)
        );
    }

    #[test]
    fn integers_convert_without_a_check() {
        assert_eq!(NonEmpty::from(0u8).into_inner(), 0u8);
        assert_eq!(NonEmpty::from(-1i64).into_inner(), -1i64);
        let id: NonEmpty<u128> = 7u128.into();
        assert_eq!(id.get(), &7u128);
    }

    /// Takes anything that converts with no check, as a consumer of the
    /// trait would.
    fn into_proof<V>(value: V) -> NonEmpty<V::Value>
    where
        V: IntoNonEmpty,
    {
        value.into_non_empty()
    }

    #[test]
    fn a_proof_converts_to_itself() {
        assert_eq!(
            into_proof(nonempty!("users/email")),
            nonempty!("users/email")
        );
        let pair = nonempty!("users/email").with(42u64);
        assert_eq!(into_proof(pair), pair);
        // The inner type needs no `MaybeEmpty` impl.
        struct Opaque(u8);
        let proof = into_proof(nonempty!("users/email").with(Opaque(3)));
        assert_eq!(proof.get().1 .0, 3);
    }

    #[test]
    fn every_integer_converts_with_zero_included() {
        assert_eq!(into_proof(0u8).into_inner(), 0u8);
        assert_eq!(into_proof(0u16).into_inner(), 0u16);
        assert_eq!(into_proof(0u32).into_inner(), 0u32);
        assert_eq!(into_proof(0u64).into_inner(), 0u64);
        assert_eq!(into_proof(0u128).into_inner(), 0u128);
        assert_eq!(into_proof(0i8).into_inner(), 0i8);
        assert_eq!(into_proof(0i16).into_inner(), 0i16);
        assert_eq!(into_proof(0i32).into_inner(), 0i32);
        assert_eq!(into_proof(0i64).into_inner(), 0i64);
        assert_eq!(into_proof(0i128).into_inner(), 0i128);
    }

    #[test]
    fn an_integer_keeps_its_sign_and_width() {
        // The annotated types fail to compile if the conversion changes the
        // width or the sign.
        let negative: NonEmpty<i8> = into_proof(-1i8);
        assert_eq!(negative.into_inner(), -1i8);
        let smallest: NonEmpty<i128> = into_proof(i128::MIN);
        assert_eq!(smallest.into_inner(), i128::MIN);
        let largest: NonEmpty<u128> = into_proof(u128::MAX);
        assert_eq!(largest.into_inner(), u128::MAX);
        let largest: NonEmpty<u8> = into_proof(u8::MAX);
        assert_eq!(largest.into_inner(), u8::MAX);
    }

    #[test]
    fn an_integer_converts_as_from_does() {
        assert_eq!(into_proof(7u64), NonEmpty::from(7u64));
        assert_eq!(into_proof(-7i32), NonEmpty::from(-7i32));
    }

    #[quickcheck]
    fn into_non_empty_keeps_any_i64(value: i64) -> bool {
        value.into_non_empty().into_inner() == value
    }

    #[quickcheck]
    fn into_non_empty_keeps_any_u128(value: u128) -> bool {
        value.into_non_empty().into_inner() == value
    }

    #[test]
    fn shapes_carrying_information_are_not_empty() {
        assert!(!"users/email".is_empty_ctx());
        assert!(!"x".is_empty_ctx());
        assert!(!String::from("x").is_empty_ctx());
        assert!(!b"raw".as_slice().is_empty_ctx());
        assert!(![1u8].is_empty_ctx());
        assert!(!vec![1u8].is_empty_ctx());
        assert!(!Cow::<[u8]>::Owned(vec![1]).is_empty_ctx());
        assert!(!Some("users/email").is_empty_ctx());
        assert!(!("users", "email").is_empty_ctx());
        // A composite that still contributes bytes on one side is not the
        // degenerate case.
        assert!(!("", "email").is_empty_ctx());
        assert!(!("users", "").is_empty_ctx());
        assert!(!(None::<&str>, "email").is_empty_ctx());
        assert!(!Some(Some("x")).is_empty_ctx());
    }

    #[test]
    fn integers_are_never_empty() {
        assert!(!0u8.is_empty_ctx());
        assert!(!0u16.is_empty_ctx());
        assert!(!0u32.is_empty_ctx());
        assert!(!0u64.is_empty_ctx());
        assert!(!0u128.is_empty_ctx());
        assert!(!0i8.is_empty_ctx());
        assert!(!0i16.is_empty_ctx());
        assert!(!0i32.is_empty_ctx());
        assert!(!0i64.is_empty_ctx());
        assert!(!0i128.is_empty_ctx());
        assert!(!7u64.is_empty_ctx());
        assert!(!Some(0u64).is_empty_ctx());
    }

    #[test]
    fn references_defer_to_the_referent() {
        let owned = String::from("x");
        assert!(!<&String as MaybeEmpty>::is_empty(&&owned));
        assert!(!<&&String as MaybeEmpty>::is_empty(&&&owned));
        let empty = String::new();
        assert!(<&String as MaybeEmpty>::is_empty(&&empty));
        assert!(!<&[u8; 3] as MaybeEmpty>::is_empty(&b"abc"));
        assert!(!<&str as MaybeEmpty>::is_empty(&"abc"));
    }

    #[test]
    fn new_checks_once_at_construction() {
        assert_eq!(NonEmpty::new("").unwrap_err(), EmptyError);
        assert_eq!(NonEmpty::new(("", "")).unwrap_err(), EmptyError);
        assert_eq!(NonEmpty::new(None::<&str>).unwrap_err(), EmptyError);

        let context = NonEmpty::new("users/email").unwrap();
        assert_eq!(context.get(), &"users/email");
        assert_eq!(context.into_inner(), "users/email");

        let nested = NonEmpty::new(("users", Some("email"))).unwrap();
        assert_eq!(nested.into_inner(), ("users", Some("email")));
    }

    #[test]
    fn from_static_accepts_a_non_empty_literal() {
        const CONTEXT: NonEmpty<&'static str> = NonEmpty::from_static("users/email");
        assert_eq!(CONTEXT.get(), &"users/email");
        assert_eq!(nonempty!("users/email"), CONTEXT);
    }

    #[test]
    #[should_panic(expected = "a non-empty context cannot be empty")]
    fn from_static_panics_on_an_empty_string_at_runtime() {
        let empty = String::new();
        // Leak so the value is genuinely `'static` yet not a compile-time
        // constant; the `const fn` runs at runtime here.
        let leaked: &'static str = Box::leak(empty.into_boxed_str());
        let _ = NonEmpty::from_static(leaked);
    }

    #[test]
    fn from_static_bytes_accepts_a_non_empty_byte_string() {
        const CONTEXT: NonEmpty<&'static [u8]> = NonEmpty::from_static_bytes(b"users/email");
        assert_eq!(CONTEXT.get(), &b"users/email".as_slice());
        assert_eq!(nonempty_bytes!(b"users/email"), CONTEXT);
    }

    #[test]
    #[should_panic(expected = "a non-empty context cannot be empty")]
    fn from_static_bytes_panics_on_empty_bytes_at_runtime() {
        let leaked: &'static [u8] = Box::leak(Vec::new().into_boxed_slice());
        let _ = NonEmpty::from_static_bytes(leaked);
    }

    #[test]
    fn nonempty_macro_accepts_any_static_constant_expression() {
        const TABLE: &str = "users";
        assert_eq!(nonempty!(TABLE).get(), &"users");
        assert_eq!(
            nonempty!(concat!("users", "/", "email")).get(),
            &"users/email"
        );
    }

    #[test]
    fn cow_is_as_empty_as_its_referent() {
        assert!(MaybeEmpty::is_empty(&Cow::<str>::Borrowed("")));
        assert!(MaybeEmpty::is_empty(&Cow::<str>::Owned(String::new())));
        assert!(!MaybeEmpty::is_empty(&Cow::<str>::Borrowed("x")));
        assert!(MaybeEmpty::is_empty(&Cow::<[u8]>::Owned(Vec::new())));
        assert!(!MaybeEmpty::is_empty(&Cow::<[u8]>::Owned(vec![1])));
    }

    #[test]
    fn error_is_displayable_and_stable() {
        assert_eq!(
            EmptyError.to_string(),
            "context value carries no caller-supplied data"
        );
    }

    #[quickcheck]
    fn new_succeeds_exactly_when_the_string_has_bytes(value: String) -> bool {
        NonEmpty::new(value.clone()).is_ok() != value.is_empty()
    }

    #[quickcheck]
    fn new_succeeds_exactly_when_the_bytes_are_non_empty(value: Vec<u8>) -> bool {
        NonEmpty::new(value.clone()).is_ok() != value.is_empty()
    }

    #[quickcheck]
    fn option_is_as_empty_as_its_payload(value: Option<String>) -> bool {
        let expected = value.as_ref().is_none_or(|inner| inner.is_empty());
        MaybeEmpty::is_empty(&value) == expected
    }

    #[quickcheck]
    fn pair_is_empty_only_when_both_sides_are(left: String, right: Vec<u8>) -> bool {
        let expected = left.is_empty() && right.is_empty();
        MaybeEmpty::is_empty(&(left, right)) == expected
    }

    /// Disambiguates from the inherent `is_empty` on `str`, `String`, `Vec`
    /// and slices so every assertion above exercises the trait.
    trait MaybeEmptyCtx {
        fn is_empty_ctx(&self) -> bool;
    }

    impl<T: MaybeEmpty + ?Sized> MaybeEmptyCtx for T {
        fn is_empty_ctx(&self) -> bool {
            MaybeEmpty::is_empty(self)
        }
    }
}
