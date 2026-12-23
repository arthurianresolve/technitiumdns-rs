use crate::Inventory;
use proc_macro2::{Span, extra::DelimSpan};
use serde_json::{Value, json};
use syn::spanned::Spanned;

impl Inventory<'_> {
    fn fragment(&self, span: Span) -> Value {
        let location = self.location(span);
        let range = span.byte_range();
        json!({"location": location, "text": &self.source[range]})
    }

    fn delimiters(&self, span: DelimSpan) -> Value {
        json!({"open": self.fragment(span.open()), "close": self.fragment(span.close())})
    }

    fn pattern_node(
        &self,
        span: Span,
        kind: &str,
        attributes: &[syn::Attribute],
        children: Vec<Value>,
        properties: Value,
    ) -> Value {
        json!({"location": self.location(span), "kind": kind,
               "attributes": attributes.iter().map(|attr| self.fragment(attr.span())).collect::<Vec<_>>(),
               "children": children, "properties": properties})
    }

    pub(super) fn pattern_shape(&self, pattern: &syn::Pat) -> Value {
        use syn::Pat;

        let children = |patterns: &syn::punctuated::Punctuated<Pat, syn::Token![,]>| {
            patterns
                .iter()
                .map(|pat| self.pattern_shape(pat))
                .collect::<Vec<_>>()
        };
        let path = |path: &syn::Path, qself: &Option<syn::QSelf>| {
            json!({"path": self.fragment(path.span()),
                   "self_type": qself.as_ref().map(|value| self.fragment(value.ty.span()))})
        };
        let enclosed = |mut properties: Value, span: DelimSpan| {
            properties["open"] = self.fragment(span.open());
            properties["close"] = self.fragment(span.close());
            properties
        };
        let (kind, attributes, children, properties): (&str, &[syn::Attribute], Vec<Value>, Value) =
            match pattern {
                Pat::Slice(value) => (
                    "slice",
                    &value.attrs,
                    children(&value.elems),
                    self.delimiters(value.bracket_token.span),
                ),
                Pat::Tuple(value) => (
                    "tuple",
                    &value.attrs,
                    children(&value.elems),
                    self.delimiters(value.paren_token.span),
                ),
                Pat::TupleStruct(value) => {
                    let properties =
                        enclosed(path(&value.path, &value.qself), value.paren_token.span);
                    (
                        "constructor",
                        &value.attrs,
                        children(&value.elems),
                        properties,
                    )
                }
                Pat::Struct(value) => {
                    let properties =
                        enclosed(path(&value.path, &value.qself), value.brace_token.span);
                    let mut fields = value.fields.iter().map(|field| self.pattern_node(
                    field.span(), "field", &field.attrs, vec![self.pattern_shape(&field.pat)],
                    json!({"member": self.fragment(field.member.span()),
                           "colon": field.colon_token.as_ref().map(|token| self.fragment(token.span()))})
                )).collect::<Vec<_>>();
                    if let Some(rest) = &value.rest {
                        fields.push(self.pattern_node(
                            rest.span(),
                            "rest",
                            &rest.attrs,
                            vec![],
                            json!({"token": self.fragment(rest.dot2_token.span())}),
                        ));
                    }
                    ("struct", &value.attrs, fields, properties)
                }
                Pat::Ident(value) => (
                    "identifier",
                    &value.attrs,
                    value
                        .subpat
                        .iter()
                        .map(|(_, pat)| self.pattern_shape(pat))
                        .collect(),
                    json!({"name": self.fragment(value.ident.span()),
                       "by_ref": value.by_ref.as_ref().map(|token| self.fragment(token.span())),
                       "mutable": value.mutability.as_ref().map(|token| self.fragment(token.span())),
                       "at": value.subpat.as_ref().map(|(token, _)| self.fragment(token.span()))}),
                ),
                Pat::Reference(value) => (
                    "reference",
                    &value.attrs,
                    vec![self.pattern_shape(&value.pat)],
                    json!({"ampersand": self.fragment(value.and_token.span()),
                       "mutable": value.mutability.as_ref().map(|token| self.fragment(token.span()))}),
                ),
                Pat::Type(value) => (
                    "typed",
                    &value.attrs,
                    vec![self.pattern_shape(&value.pat)],
                    json!({"colon": self.fragment(value.colon_token.span()), "type": self.fragment(value.ty.span())}),
                ),
                Pat::Paren(value) => (
                    "group",
                    &value.attrs,
                    vec![self.pattern_shape(&value.pat)],
                    self.delimiters(value.paren_token.span),
                ),
                Pat::Or(value) => (
                    "alternatives",
                    &value.attrs,
                    value
                        .cases
                        .iter()
                        .map(|pat| self.pattern_shape(pat))
                        .collect(),
                    json!({"leading_bar": value.leading_vert.as_ref().map(|token| self.fragment(token.span()))}),
                ),
                Pat::Guard(value) => (
                    "guarded",
                    &value.attrs,
                    vec![self.pattern_shape(&value.pat)],
                    json!({"if": self.fragment(value.if_token.span()), "guard": self.fragment(value.guard.span())}),
                ),
                Pat::Range(value) => (
                    "range",
                    &value.attrs,
                    vec![],
                    json!({"start": value.start.as_ref().map(|expr| self.fragment(expr.span())),
                       "operator": self.fragment(value.limits.span()),
                       "end": value.end.as_ref().map(|expr| self.fragment(expr.span()))}),
                ),
                Pat::Path(value) => (
                    "path",
                    &value.attrs,
                    vec![],
                    path(&value.path, &value.qself),
                ),
                Pat::Wild(value) => (
                    "wildcard",
                    &value.attrs,
                    vec![],
                    json!({"token": self.fragment(value.underscore_token.span())}),
                ),
                Pat::Rest(value) => (
                    "rest",
                    &value.attrs,
                    vec![],
                    json!({"token": self.fragment(value.dot2_token.span())}),
                ),
                Pat::Lit(value) => (
                    "literal",
                    &value.attrs,
                    vec![],
                    json!({"expression": self.fragment(pattern.span())}),
                ),
                Pat::Macro(value) => (
                    "macro",
                    &value.attrs,
                    vec![],
                    json!({"expression": self.fragment(pattern.span())}),
                ),
                Pat::Const(value) => (
                    "constant_block",
                    &value.attrs,
                    vec![],
                    json!({"expression": self.fragment(pattern.span())}),
                ),
                _ => (
                    "unparsed",
                    &[],
                    vec![],
                    json!({"expression": self.fragment(pattern.span())}),
                ),
            };
        self.pattern_node(pattern.span(), kind, attributes, children, properties)
    }
}
