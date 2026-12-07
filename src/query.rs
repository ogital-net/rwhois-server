//! Query AST + parser (RFC 2167 §3.4).
//!
//! ABNF (RFC 2167 §3.4):
//! ```text
//! rwhois-query      = [class-name space] query crlf
//! query             = query-string / attribute-query / query bin-boolean query
//! query-char        = <any-char, except """, space, tab>
//! quoted-query-char = query-char / space / tab / "
//! query-string      = ["*"] 1*query-char ["*"] /
//!                     """ ["*"] 1*quoted-query-char ["*"] """
//! attribute-query   = attribute-name "=" query-string
//! bin-boolean       = "and" / "or"
//! ```
//!
//! Because `and` and `or` are the only combinators between query terms, an
//! optional leading `class-name` is unambiguous at parse time: if the input
//! begins with a bare `1*id-char` token (other than `and`/`or`) followed by
//! whitespace and another token that is not `and`/`or`, that leading token is
//! parsed into [`Query::class`]. Handlers should validate `query.class` against
//! their known classes and return [`ResponseCode::INVALID_CLASS`] (341) if
//! unknown.
//!
//! In addition to the strict RFC ABNF, this parser accepts the `attr!=value`
//! operator found in the reference C parser (`ref/rwhoisd/mkdb/parse.{l,y}`).
//!
//! Boolean operators are case-insensitive and left-associative with equal
//! precedence (no parentheses are defined by the RFC). Quoted strings may carry
//! leading/trailing `*` wildcards inside the quotes per RFC §3.4.

use std::fmt;

use crate::{Error, ResponseCode};

/// Parsed query expression with an optional class scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Optional leading class scope (`domain example.com` → `Some("domain")`).
    pub class: Option<String>,
    /// Top-level expression.
    pub expr: Expr,
    /// Original raw text the parser was given.
    pub raw: String,
}

/// Boolean expression tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// A leaf term.
    Term(Term),
    /// `lhs and rhs`.
    And(Box<Expr>, Box<Expr>),
    /// `lhs or rhs`.
    Or(Box<Expr>, Box<Expr>),
}

/// One leaf of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    /// `attr=value`.
    AttrEq {
        /// Attribute name.
        attr: String,
        /// Right-hand value.
        value: Value,
    },
    /// `attr!=value` (extension over the strict RFC ABNF; accepted by the
    /// reference C parser).
    AttrNe {
        /// Attribute name.
        attr: String,
        /// Right-hand value.
        value: Value,
    },
    /// A bare `query-string` matched against any attribute.
    Value(Value),
}

/// A query value, possibly wildcarded or quoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// Decoded text content (without surrounding quotes or leading/trailing
    /// wildcard `*`s).
    pub text: String,
    /// Match style derived from leading/trailing `*`.
    pub kind: ValueKind,
    /// Whether the value was enclosed in double quotes on the wire.
    pub quoted: bool,
}

/// Match style for a [`Value`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// Exact match (`foo` or `"foo"`).
    Exact,
    /// Prefix match (`foo*` or `"foo*"`).
    Prefix,
    /// Suffix match (`*foo` or `"*foo"`).
    Suffix,
    /// Substring match (`*foo*` or `"*foo*"`).
    Substring,
}

// --------------------------------------------------------------------------
// Parser
// --------------------------------------------------------------------------

impl Query {
    /// Parse one query line (no terminator).
    ///
    /// # Errors
    /// Returns [`Error::Protocol`] with [`ResponseCode::INVALID_QUERY_SYNTAX`]
    /// (350) when the input is empty, contains an unterminated quoted string,
    /// has a missing value after `=` / `!=`, uses invalid boolean syntax, or
    /// has stray trailing input.
    pub fn parse(input: &str) -> crate::Result<Self> {
        let raw = input.to_owned();
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                "empty query",
            ));
        }
        let mut p = Parser::new(trimmed);
        let class = p.try_leading_class();
        let expr = p.parse_expr()?;
        p.skip_ws();
        if !p.eof() {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                format!("unexpected trailing input: {:?}", &p.input[p.pos..]),
            ));
        }
        Ok(Query { class, expr, raw })
    }
}

impl fmt::Display for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn is_ws(c: char) -> bool {
    c == ' ' || c == '\t'
}

fn is_bool_keyword(s: &str) -> bool {
    s.eq_ignore_ascii_case("and") || s.eq_ignore_ascii_case("or")
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn peek(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if is_ws(c) {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    /// Peek whether the current position starts with a boolean keyword (`and`
    /// or `or`, case-insensitive) followed by whitespace or EOF.
    fn peek_bool_keyword(&self) -> bool {
        let rest = &self.input[self.pos..];
        for kw in ["and", "or"] {
            if rest.len() >= kw.len() && rest[..kw.len()].eq_ignore_ascii_case(kw) {
                let next = rest[kw.len()..].chars().next();
                if next.is_none_or(is_ws) {
                    return true;
                }
            }
        }
        false
    }

    /// Try to consume an optional leading `class-name` before `query`.
    ///
    /// Succeeds iff the input begins with a bare `1*id-char` token (not `and`
    /// or `or`), followed immediately by whitespace, followed by another token
    /// that is NOT `and` or `or`.
    fn try_leading_class(&mut self) -> Option<String> {
        let save = self.pos;
        let token = self.consume_id_chars();
        if token.is_empty() || is_bool_keyword(&token) {
            self.pos = save;
            return None;
        }
        // Must be followed by whitespace (not `=`, `!=`, `*`, `"`, or EOF).
        if !self.peek().is_some_and(is_ws) {
            self.pos = save;
            return None;
        }
        self.skip_ws();
        if self.eof() || self.peek_bool_keyword() {
            self.pos = save;
            return None;
        }
        Some(token)
    }

    /// Try to consume a boolean keyword (`and` or `or`, case-insensitive)
    /// followed by whitespace or EOF.
    fn try_keyword(&mut self, kw: &str) -> bool {
        let rest = &self.input[self.pos..];
        if rest.len() < kw.len() || !rest[..kw.len()].eq_ignore_ascii_case(kw) {
            return false;
        }
        let after = &rest[kw.len()..];
        if after.chars().next().is_some_and(|c| !is_ws(c)) {
            return false;
        }
        self.pos += kw.len();
        self.skip_ws();
        true
    }

    /// Ensure the just-parsed token ends cleanly at whitespace or EOF.
    fn expect_token_boundary(&self) -> crate::Result<()> {
        match self.peek() {
            None => Ok(()),
            Some(c) if is_ws(c) => Ok(()),
            Some(c) => Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                format!("unexpected character {c:?} after token"),
            )),
        }
    }

    /// `expr := term (("and" | "or") term)*`
    fn parse_expr(&mut self) -> crate::Result<Expr> {
        self.skip_ws();
        let mut lhs = Expr::Term(self.parse_term()?);
        loop {
            self.skip_ws();
            if self.eof() {
                break;
            }
            if self.try_keyword("and") {
                let rhs = self.parse_term()?;
                lhs = Expr::And(Box::new(lhs), Box::new(Expr::Term(rhs)));
                continue;
            }
            if self.try_keyword("or") {
                let rhs = self.parse_term()?;
                lhs = Expr::Or(Box::new(lhs), Box::new(Expr::Term(rhs)));
                continue;
            }
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                format!("expected 'and' or 'or' before {:?}", &self.input[self.pos..]),
            ));
        }
        Ok(lhs)
    }

    fn parse_term(&mut self) -> crate::Result<Term> {
        self.skip_ws();
        if self.eof() {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                "unexpected end of query",
            ));
        }
        // Quoted bare value?
        if self.peek() == Some('"') {
            let val = self.parse_quoted_value()?;
            self.expect_token_boundary()?;
            return Ok(Term::Value(val));
        }
        // Reject leading operator with missing attribute name (`=foo`, `!=foo`).
        if self.peek() == Some('=') || self.input[self.pos..].starts_with("!=") {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                "missing attribute name before operator",
            ));
        }
        // Try `attr=…` / `attr!=…`.
        let start = self.pos;
        let token = self.consume_id_chars();
        if !token.is_empty() {
            match self.peek() {
                Some('=') => {
                    self.pos += 1;
                    let val = self.parse_value_after_op()?;
                    return Ok(Term::AttrEq {
                        attr: token,
                        value: val,
                    });
                }
                Some('!') if self.input[self.pos..].starts_with("!=") => {
                    self.pos += 2;
                    let val = self.parse_value_after_op()?;
                    return Ok(Term::AttrNe {
                        attr: token,
                        value: val,
                    });
                }
                _ => {}
            }
        }
        // Otherwise it's a bare query-string. Rewind and parse as such.
        self.pos = start;
        let val = self.parse_query_string()?;
        if val.kind == ValueKind::Exact && is_bool_keyword(&val.text) {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                format!("unexpected boolean keyword {:?}", val.text),
            ));
        }
        Ok(Term::Value(val))
    }

    fn parse_value_after_op(&mut self) -> crate::Result<Value> {
        if self.eof() || self.peek().is_some_and(is_ws) {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                "missing value after operator",
            ));
        }
        let val = if self.peek() == Some('"') {
            self.parse_quoted_value()?
        } else {
            self.parse_query_string()?
        };
        self.expect_token_boundary()?;
        Ok(val)
    }

    fn consume_id_chars(&mut self) -> String {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        self.input[start..self.pos].to_owned()
    }

    /// Unquoted `["*"] 1*query-char ["*"]`.
    fn parse_query_string(&mut self) -> crate::Result<Value> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if is_ws(c) {
                break;
            }
            if c == '"' {
                return Err(Error::protocol(
                    ResponseCode::INVALID_QUERY_SYNTAX,
                    "unexpected quote inside unquoted query string",
                ));
            }
            self.pos += c.len_utf8();
        }
        split_wildcards(&self.input[start..self.pos], false)
    }

    /// Quoted `""" ["*"] 1*quoted-query-char ["*"] """` (RFC 2167 §3.4).
    /// Leading and/or trailing `*` inside the quotes select wildcard matching.
    fn parse_quoted_value(&mut self) -> crate::Result<Value> {
        debug_assert_eq!(self.peek(), Some('"'));
        self.pos += 1;
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == '"' {
                break;
            }
            self.pos += c.len_utf8();
        }
        if self.peek() != Some('"') {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                "unterminated quoted string",
            ));
        }
        let inner = &self.input[start..self.pos];
        self.pos += 1; // closing quote
        if inner.is_empty() {
            return Err(Error::protocol(
                ResponseCode::INVALID_QUERY_SYNTAX,
                "empty quoted string",
            ));
        }
        split_wildcards(inner, true)
    }
}

fn split_wildcards(raw: &str, quoted: bool) -> crate::Result<Value> {
    let (leading_star, rest) = match raw.strip_prefix('*') {
        Some(r) => (true, r),
        None => (false, raw),
    };
    let (trailing_star, text) = match rest.strip_suffix('*') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    if text.is_empty() {
        return Err(Error::protocol(
            ResponseCode::INVALID_QUERY_SYNTAX,
            "empty query string",
        ));
    }
    let kind = match (leading_star, trailing_star) {
        (false, false) => ValueKind::Exact,
        (false, true) => ValueKind::Prefix,
        (true, false) => ValueKind::Suffix,
        (true, true) => ValueKind::Substring,
    };
    Ok(Value {
        text: text.to_owned(),
        kind,
        quoted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val_exact(s: &str) -> Value {
        Value {
            text: s.into(),
            kind: ValueKind::Exact,
            quoted: false,
        }
    }

    #[test]
    fn parses_bare_exact_value() {
        let q = Query::parse("ibm").unwrap();
        assert_eq!(q.expr, Expr::Term(Term::Value(val_exact("ibm"))));
        assert!(q.class.is_none());
    }

    #[test]
    fn parses_prefix_suffix_substring_wildcards() {
        // RFC 2167 §3.4: `["*"] 1*query-char ["*"]`.
        let q = Query::parse("foo*").unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::Value(Value {
                text: "foo".into(),
                kind: ValueKind::Prefix,
                quoted: false,
            }))
        );
        let q = Query::parse("*foo").unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::Value(Value {
                text: "foo".into(),
                kind: ValueKind::Suffix,
                quoted: false,
            }))
        );
        let q = Query::parse("*foo*").unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::Value(Value {
                text: "foo".into(),
                kind: ValueKind::Substring,
                quoted: false,
            }))
        );
    }

    #[test]
    fn parses_quoted_value_with_spaces_and_wildcards() {
        let q = Query::parse(r#""hello world""#).unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::Value(Value {
                text: "hello world".into(),
                kind: ValueKind::Exact,
                quoted: true,
            }))
        );

        // RFC 2167 §3.4: `""" ["*"] 1*quoted-query-char ["*"] """`
        let q = Query::parse(r#""*Acme Corp*""#).unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::Value(Value {
                text: "Acme Corp".into(),
                kind: ValueKind::Substring,
                quoted: true,
            }))
        );
    }

    #[test]
    fn parses_attribute_eq_and_ne() {
        // RFC 2167 §3.4 attribute-query = attribute-name "=" query-string
        let q = Query::parse("Domain-Name=konabo.com").unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::AttrEq {
                attr: "Domain-Name".into(),
                value: val_exact("konabo.com"),
            })
        );

        // C-extension: attr!=value
        let q = Query::parse("Org-Name!=ACME").unwrap();
        assert_eq!(
            q.expr,
            Expr::Term(Term::AttrNe {
                attr: "Org-Name".into(),
                value: val_exact("ACME"),
            })
        );
    }

    #[test]
    fn attribute_eq_with_quoted_value() {
        // RFC 2167 §3.3.7 example: contact Last-Name="Beeblebrox"
        let q = Query::parse(r#"contact Last-Name="Beeblebrox""#).unwrap();
        assert_eq!(q.class.as_deref(), Some("contact"));
        assert_eq!(
            q.expr,
            Expr::Term(Term::AttrEq {
                attr: "Last-Name".into(),
                value: Value {
                    text: "Beeblebrox".into(),
                    kind: ValueKind::Exact,
                    quoted: true,
                },
            })
        );
    }

    #[test]
    fn boolean_and_or_left_associative() {
        // RFC 2167 §3.4 example: "ibm and jubliana*"
        let q = Query::parse("ibm and jubliana*").unwrap();
        assert!(q.class.is_none());
        assert_eq!(
            q.expr,
            Expr::And(
                Box::new(Expr::Term(Term::Value(val_exact("ibm")))),
                Box::new(Expr::Term(Term::Value(Value {
                    text: "jubliana".into(),
                    kind: ValueKind::Prefix,
                    quoted: false,
                }))),
            )
        );

        let q = Query::parse("a or b and c").unwrap();
        assert!(q.class.is_none());
        // left-associative, equal precedence
        assert_eq!(
            q.expr,
            Expr::And(
                Box::new(Expr::Or(
                    Box::new(Expr::Term(Term::Value(val_exact("a")))),
                    Box::new(Expr::Term(Term::Value(val_exact("b")))),
                )),
                Box::new(Expr::Term(Term::Value(val_exact("c")))),
            )
        );
    }

    #[test]
    fn boolean_keywords_are_case_insensitive_and_not_confused_with_class() {
        let q = Query::parse("domain OR foo").unwrap();
        assert!(q.class.is_none());
        assert_eq!(
            q.expr,
            Expr::Or(
                Box::new(Expr::Term(Term::Value(val_exact("domain")))),
                Box::new(Expr::Term(Term::Value(val_exact("foo")))),
            )
        );

        let q = Query::parse("domain AND foo").unwrap();
        assert!(q.class.is_none());
        assert!(matches!(q.expr, Expr::And(_, _)));

        let q = Query::parse("a AND b OR c").unwrap();
        match q.expr {
            Expr::Or(l, _) => assert!(matches!(*l, Expr::And(_, _))),
            _ => panic!("expected or-and tree"),
        }
    }

    #[test]
    fn leading_class_prefix_is_parsed_cleanly() {
        let q = Query::parse("domain rwhois.net").unwrap();
        assert_eq!(q.class.as_deref(), Some("domain"));
        assert_eq!(q.expr, Expr::Term(Term::Value(val_exact("rwhois.net"))));

        let q = Query::parse("domain ibm and jubliana*").unwrap();
        assert_eq!(q.class.as_deref(), Some("domain"));
        assert!(matches!(q.expr, Expr::And(_, _)));

        // Single bare token is a query value, not a class.
        let q = Query::parse("domain").unwrap();
        assert!(q.class.is_none());
        assert_eq!(q.expr, Expr::Term(Term::Value(val_exact("domain"))));
    }

    #[test]
    fn rejects_invalid_syntax() {
        for bad in [
            "",
            "    ",
            r#""abc"#,
            r#""""#,
            "*",
            "**",
            r#""*""#,
            r#""**""#,
            "foo=",
            "foo!=",
            "=foo",
            "!=foo",
            "foo bar baz",
            r#""foo" bar"#,
            r#"foo"bar""#,
            r#""foo"bar"#,
            "and foo",
            "or foo",
            "foo and",
            "foo or",
            "foo and or bar",
            "a=1 b=2",
        ] {
            assert!(
                Query::parse(bad).is_err(),
                "expected syntax error for {bad:?}"
            );
        }
    }

    #[test]
    fn allows_quoted_boolean_keywords_as_values() {
        let q = Query::parse(r#"foo and "or""#).unwrap();
        assert!(matches!(q.expr, Expr::And(_, _)));
    }
}
