//! Pre-expansion Rust syntax facts. This program supplies no coverage verdict.

use proc_macro2::Span;
use serde_json::{Value, json};
use std::{collections::BTreeSet, env, fs, process};
use syn::{
    BinOp, Expr, ReturnType, Stmt, Type, UnOp,
    parse::Parser,
    spanned::Spanned,
    visit::{self, Visit},
};

mod pattern;

struct Inventory<'a> {
    source: &'a str,
    lines: Vec<usize>,
    records: Vec<Value>,
    conditions: BTreeSet<(usize, usize)>,
    bool_return: bool,
}

fn is_bool(output: &ReturnType) -> bool {
    matches!(output, ReturnType::Type(_, ty) if matches!(ty.as_ref(), Type::Path(path) if path.qself.is_none() && path.path.is_ident("bool")))
}

impl<'a> Inventory<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            lines: std::iter::once(0)
                .chain(
                    source
                        .bytes()
                        .enumerate()
                        .filter_map(|(i, b)| (b == b'\n').then_some(i + 1)),
                )
                .collect(),
            records: Vec::new(),
            conditions: BTreeSet::new(),
            bool_return: false,
        }
    }

    fn position(&self, offset: usize) -> [usize; 2] {
        let line = self.lines.partition_point(|start| *start <= offset) - 1;
        [line + 1, offset - self.lines[line] + 1]
    }

    fn location(&self, span: Span) -> Value {
        let range = span.byte_range();
        assert!(range.start < range.end && range.end <= self.source.len());
        assert!(
            self.source.is_char_boundary(range.start) && self.source.is_char_boundary(range.end)
        );
        let [line, col] = self.position(range.start);
        let [end, stop] = self.position(range.end);
        json!({"bytes": [range.start, range.end], "span": [line, col, end, stop]})
    }

    fn add(&mut self, kind: &str, span: Span, detail: Value) {
        self.records
            .push(json!({"kind": kind, "location": self.location(span), "detail": detail}));
    }

    fn tree(&mut self, expr: &Expr) -> Value {
        let range = expr.span().byte_range();
        self.conditions.insert((range.start, range.end));
        let node = match expr {
            Expr::Binary(binary) if matches!(binary.op, BinOp::And(_) | BinOp::Or(_)) => {
                json!({"op": if matches!(binary.op, BinOp::And(_)) { "and" } else { "or" },
                       "children": [self.tree(&binary.left), self.tree(&binary.right)]})
            }
            Expr::Unary(unary) if matches!(unary.op, UnOp::Not(_)) => {
                json!({"op": "not", "children": [self.tree(&unary.expr)]})
            }
            Expr::Paren(paren) => json!({"op": "group", "children": [self.tree(&paren.expr)]}),
            Expr::Group(group) => json!({"op": "group", "children": [self.tree(&group.expr)]}),
            Expr::Let(_) => {
                json!({"op": "pattern", "support": "pattern observation requires qualification"})
            }
            _ => json!({"op": "atom"}),
        };
        json!({"location": self.location(expr.span()), "node": node})
    }

    fn decision(&mut self, kind: &str, expr: &Expr) {
        let tree = self.tree(expr);
        self.add(kind, expr.span(), tree);
    }

    fn tail(&mut self, body: &syn::Block, output: &ReturnType) {
        if is_bool(output)
            && let Some(Stmt::Expr(expr, None)) = body.stmts.last()
            && !matches!(expr, Expr::Return(_))
        {
            self.decision("boolean_return", expr);
        }
    }

    fn function(&mut self, signature: &syn::Signature, body: Option<&syn::Block>) {
        self.add("function", signature.span(), json!({"name": signature.ident.to_string(),
            "explicit_bool_output": is_bool(&signature.output), "support": "types, cfg and callable ownership require resolution"}));
        if let Some(body) = body {
            self.add("function_body", body.span(), json!({
                "name": signature.ident.to_string(),
                "signature": self.location(signature.span()),
                "asynchronous": signature.asyncness.is_some(),
                "support": "syntax containment only; invocation and build participation require review"
            }));
        }
    }

    fn repetition(&mut self, construct: &str, span: Span) {
        self.add(
            "repeat_region",
            span,
            json!({"construct": construct,
            "support": "repetition containment only; iteration and exit require review"}),
        );
    }

    fn condition_pattern(&mut self, pattern: &syn::Pat) {
        self.add(
            "condition_pattern",
            pattern.span(),
            json!({"support": "pattern observation requires qualification", "shape": self.pattern_shape(pattern)}),
        );
    }
}

impl<'ast> Visit<'ast> for Inventory<'_> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.function(&node.sig, Some(&node.block));
        let previous = self.bool_return;
        self.bool_return = is_bool(&node.sig.output);
        self.tail(&node.block, &node.sig.output);
        visit::visit_item_fn(self, node);
        self.bool_return = previous;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.function(&node.sig, Some(&node.block));
        let previous = self.bool_return;
        self.bool_return = is_bool(&node.sig.output);
        self.tail(&node.block, &node.sig.output);
        visit::visit_impl_item_fn(self, node);
        self.bool_return = previous;
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.function(&node.sig, node.default.as_ref());
        let previous = self.bool_return;
        self.bool_return = is_bool(&node.sig.output);
        if let Some(body) = &node.default {
            self.tail(body, &node.sig.output);
        }
        visit::visit_trait_item_fn(self, node);
        self.bool_return = previous;
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.decision("if_condition", &node.cond);
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.decision("while_condition", &node.cond);
        self.repetition("while", node.span());
        visit::visit_expr_while(self, node);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.add(
            "match_pattern",
            node.pat.span(),
            json!({"support": "pattern observation requires qualification", "shape": self.pattern_shape(&node.pat)}),
        );
        visit::visit_arm(self, node);
    }

    fn visit_pat_guard(&mut self, node: &'ast syn::PatGuard) {
        self.decision("match_guard", &node.guard);
        visit::visit_pat_guard(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init
            && init.diverge.is_some()
        {
            self.condition_pattern(&node.pat);
            self.add(
                "let_else",
                node.span(),
                json!({"support": "pattern observation requires qualification"}),
            );
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.condition_pattern(&node.pat);
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if self.bool_return
            && let Some(expr) = &node.expr
        {
            self.decision("boolean_return", expr);
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        self.add("closure", node.span(), json!({"explicit_bool_output": is_bool(&node.output), "support": "inferred closure types are unresolved"}));
        let previous = self.bool_return;
        self.bool_return = is_bool(&node.output);
        if self.bool_return {
            self.decision("boolean_return", &node.body);
        }
        visit::visit_expr_closure(self, node);
        self.bool_return = previous;
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        let previous = self.bool_return;
        self.bool_return = false;
        self.add(
            "async_block",
            node.span(),
            json!({"support": "async return type and generated state machine unresolved"}),
        );
        visit::visit_expr_async(self, node);
        self.bool_return = previous;
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if [
            "any",
            "all",
            "position",
            "find",
            "find_map",
            "retain",
            "retain_mut",
            "is_some_and",
            "is_none_or",
            "is_ok_and",
            "is_err_and",
            "map_or",
            "map_or_else",
            "filter",
            "filter_map",
            "and_then",
            "or_else",
            "then",
            "then_some",
            "ok_or",
            "ok_or_else",
            "unwrap_or",
            "unwrap_or_else",
            "get_or_insert_with",
        ]
        .contains(&name.as_str())
        {
            self.add("conditional_method", node.span(), json!({"name": name, "support": "callee type and conditional semantics unresolved"}));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.add("macro", node.span(), json!({"path": node.path.segments.iter().map(|p| p.ident.to_string()).collect::<Vec<_>>().join("::"), "support": "macro expansion is not inventoried"}));
        // `format!` accepts ordinary Rust expressions after its format string.
        // Inventory those source expressions without treating the format
        // string or the expanded macro as Rust syntax. Other macros remain
        // opaque because their token languages are macro-specific.
        if node.path.is_ident("format") {
            let parser = syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated;
            if let Ok(arguments) = parser.parse2(node.tokens.clone()) {
                for argument in arguments {
                    self.visit_expr(&argument);
                }
            }
        }
        visit::visit_macro(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if !node.path().is_ident("doc") {
            self.add("attribute", node.span(), json!({"path": node.path().segments.iter().map(|p| p.ident.to_string()).collect::<Vec<_>>().join("::"), "support": "cfg selection and generated code unresolved"}));
        }
        visit::visit_attribute(self, node);
    }

    fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
        self.add(
            "propagation",
            node.question_token.span(),
            json!({"support": "propagated exit requires an occurrence observer"}),
        );
        visit::visit_expr_try(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.repetition("for", node.span());
        self.add(
            "for_loop",
            node.expr.span(),
            json!({"support": "iterator progress and exit unresolved"}),
        );
        visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.add(
            "match",
            node.expr.span(),
            json!({"support": "pattern arms and discriminant require qualification"}),
        );
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.repetition("loop", node.span());
        self.add("loop", node.loop_token.span(), Value::Null);
        visit::visit_expr_loop(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast syn::ExprBreak) {
        self.add("break", node.span(), Value::Null);
        visit::visit_expr_break(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if let Expr::Unary(unary) = node
            && matches!(unary.op, UnOp::Not(_))
        {
            let range = node.span().byte_range();
            if !self.conditions.contains(&(range.start, range.end)) {
                self.add(
                    "negation",
                    node.span(),
                    json!({"support": "operand and output types unresolved"}),
                );
            }
        }
        if let Expr::Binary(binary) = node {
            let range = node.span().byte_range();
            if !self.conditions.contains(&(range.start, range.end))
                && matches!(
                    binary.op,
                    BinOp::And(_)
                        | BinOp::Or(_)
                        | BinOp::Eq(_)
                        | BinOp::Ne(_)
                        | BinOp::Lt(_)
                        | BinOp::Le(_)
                        | BinOp::Gt(_)
                        | BinOp::Ge(_)
                )
            {
                self.decision("boolean_value", node);
            }
        }
        if let Expr::Verbatim(tokens) = node {
            self.add(
                "unparsed_expression",
                tokens.span(),
                json!({"support": "unparsed syntax"}),
            );
        }
        visit::visit_expr(self, node);
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        if let syn::Item::Verbatim(tokens) = node {
            self.add(
                "unparsed_item",
                tokens.span(),
                json!({"support": "unparsed syntax"}),
            );
        }
        visit::visit_item(self, node);
    }
}

fn inventory(source: &str) -> syn::Result<Vec<Value>> {
    // Keep byte positions stable when accepting Rust's BOM/shebang prefix.
    let bom = if source.starts_with('\u{feff}') { 3 } else { 0 };
    let mut parse_source = " ".repeat(bom) + &source[bom..];
    if source[bom..].starts_with("#!") && !source[bom..].starts_with("#![") {
        let end = source[bom..].find('\n').map_or(source.len(), |i| bom + i);
        parse_source.replace_range(bom..end, &" ".repeat(end - bom));
    }
    let file = syn::parse_file(&parse_source)?;
    let mut visitor = Inventory::new(source);
    visitor.visit_file(&file);
    visitor.records.sort_by_key(|row| {
        (
            row["location"]["bytes"][0].as_u64().unwrap(),
            row["location"]["bytes"][1].as_u64().unwrap(),
            row["kind"].as_str().unwrap().to_owned(),
        )
    });
    visitor.records.dedup();
    Ok(visitor.records)
}

fn main() {
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let mut args = env::args().skip(1);
        let path = args.next().ok_or("expected one Rust source path")?;
        if args.next().is_some() {
            return Err("expected one Rust source path".into());
        }
        let source = fs::read_to_string(path)?;
        let records = inventory(&source)?;
        println!(
            "{}",
            json!({"schema": "tdns-source-inventory.v2", "syn": "3.0.6", "records": records})
        );
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("{error}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind<'a>(rows: &'a [Value], name: &str) -> Vec<&'a Value> {
        rows.iter().filter(|row| row["kind"] == name).collect()
    }

    fn text<'a>(source: &'a str, row: &Value) -> &'a str {
        let range = &row["location"]["bytes"];
        &source[range[0].as_u64().unwrap() as usize..range[1].as_u64().unwrap() as usize]
    }

    fn atoms<'a>(source: &'a str, tree: &Value) -> Vec<&'a str> {
        if tree["node"]["op"] == "atom" {
            return vec![text(source, tree)];
        }
        tree["node"]["children"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|child| atoms(source, child))
            .collect()
    }

    #[test]
    fn ordered_nested_negation_and_repeated_operands_keep_distinct_spans() {
        let source = "fn f(a: bool, b: bool) -> bool { if a && (!b || a) { true } else { false } }";
        let rows = inventory(source).unwrap();
        let conditions = kind(&rows, "if_condition");
        let tree = &conditions[0]["detail"];
        assert_eq!(tree["node"]["op"], "and");
        assert_eq!(atoms(source, tree), ["a", "b", "a"]);
        assert_ne!(
            tree["node"]["children"][0]["location"],
            tree["node"]["children"][1]["location"]
        );
        assert!(kind(&rows, "boolean_value").is_empty());
    }

    #[test]
    fn returned_boolean_is_not_counted_again_as_a_standalone_value() {
        let rows = inventory("fn f(a: bool, b: bool) -> bool { a || b }").unwrap();
        assert_eq!(kind(&rows, "boolean_return").len(), 1);
        assert!(kind(&rows, "boolean_value").is_empty());
        assert_eq!(
            kind(&rows, "boolean_return")[0]["detail"]["node"]["op"],
            "or"
        );
    }

    #[test]
    fn comparison_assignments_and_call_argument_logic_remain_visible() {
        let source = "fn f(n: u32, a: bool, b: bool) { let flag = n > 0; if check(a && b) { use_it(flag); } }";
        let rows = inventory(source).unwrap();
        let values = kind(&rows, "boolean_value");
        assert_eq!(
            values
                .iter()
                .map(|row| text(source, row))
                .collect::<Vec<_>>(),
            ["n > 0", "a && b"]
        );
        assert_eq!(kind(&rows, "if_condition").len(), 1);
    }

    #[test]
    fn match_guard_is_separate_from_unsupported_pattern() {
        let rows = inventory(
            "fn f(n: Option<u32>) { match n { Some(x) if x > 0 && x < 2 => (), _ => () } }",
        )
        .unwrap();
        assert_eq!(kind(&rows, "match_pattern").len(), 2);
        let guards = kind(&rows, "match_guard");
        assert_eq!(guards.len(), 1);
        assert_eq!(guards[0]["detail"]["node"]["op"], "and");
        assert!(kind(&rows, "boolean_value").is_empty());
    }

    #[test]
    fn let_chains_while_patterns_and_let_else_are_retained() {
        let source = "fn f(n: Option<u32>) { if let Some(x) = n && x > 0 {} while let Some(x) = n {} let Some(x) = n else { return }; }";
        let rows = inventory(source).unwrap();
        assert_eq!(
            kind(&rows, "if_condition")[0]["detail"]["node"]["children"][0]["node"]["op"],
            "pattern"
        );
        assert_eq!(
            kind(&rows, "while_condition")[0]["detail"]["node"]["op"],
            "pattern"
        );
        assert_eq!(kind(&rows, "let_else").len(), 1);
        let patterns = kind(&rows, "condition_pattern");
        assert_eq!(patterns.len(), 3);
        assert!(patterns.iter().all(|row| text(source, row) == "Some(x)"));
        assert_ne!(patterns[0]["location"], patterns[1]["location"]);
        assert_ne!(patterns[1]["location"], patterns[2]["location"]);
    }

    #[test]
    fn both_propagation_occurrences_in_double_try_are_retained() {
        let source = "async fn f() -> Result<(), E> { work().await??; Ok(()) }";
        let rows = inventory(source).unwrap();
        let tries = kind(&rows, "propagation");
        assert_eq!(tries.len(), 2);
        assert!(tries.iter().all(|row| text(source, row) == "?"));
        assert_ne!(tries[0]["location"], tries[1]["location"]);
    }

    #[test]
    fn strings_and_nested_comments_do_not_invent_decisions_and_macros_stay_opaque() {
        let source = "/* outer /* if a && b {} */ inner */ fn f() { let s = r###\"if a || b {}\"###; matches!(x, Some(y) if y > 0); }";
        let rows = inventory(source).unwrap();
        assert!(kind(&rows, "if_condition").is_empty());
        assert!(kind(&rows, "match_guard").is_empty());
        assert!(kind(&rows, "boolean_value").is_empty());
        assert_eq!(kind(&rows, "macro").len(), 1);
        assert_eq!(kind(&rows, "macro")[0]["detail"]["path"], "matches");
    }

    #[test]
    fn format_macro_arguments_expose_rust_expressions_without_expanding_other_macros() {
        let source = r#"fn f(a: bool, b: bool) {
            format!("{}", if a && !b { "yes" } else { "no" });
            matches!(value, Some(item) if item > 0);
        }"#;
        let rows = inventory(source).unwrap();
        let macros = kind(&rows, "macro");
        assert_eq!(macros.len(), 2);
        assert_eq!(macros[0]["detail"]["path"], "format");
        assert_eq!(macros[1]["detail"]["path"], "matches");

        let conditions = kind(&rows, "if_condition");
        assert_eq!(conditions.len(), 1);
        assert_eq!(text(source, conditions[0]), "a && !b");
        assert_eq!(conditions[0]["detail"]["node"]["op"], "and");
        assert_eq!(
            conditions[0]["detail"]["node"]["children"][1]["node"]["op"],
            "not"
        );
        assert!(kind(&rows, "match_guard").is_empty());
    }

    #[test]
    fn unicode_crlf_bom_and_shebang_preserve_byte_coordinates() {
        let source = "\u{feff}#!/usr/bin/env rust\r\nfn f(){let ü=\"é\"; if ü.len()>0{} }\r\n";
        let rows = inventory(source).unwrap();
        let condition = kind(&rows, "if_condition")[0];
        assert_eq!(text(source, condition), "ü.len()>0");
        assert_eq!(
            condition["location"]["bytes"][0],
            source.find("ü.len()").unwrap()
        );
        assert_eq!(condition["location"]["span"][0], 2);
        assert_eq!(
            condition["location"]["span"][1],
            "fn f(){let ü=\"é\"; if ".len() + 1
        );
    }

    #[test]
    fn nested_closure_async_and_function_returns_do_not_inherit_the_outer_bool_type() {
        let source = "fn f() -> bool { fn g() -> u8 { return 7; } let _ = || { return 8; }; let _ = async { return 9; }; return true }";
        let rows = inventory(source).unwrap();
        let returns = kind(&rows, "boolean_return");
        assert_eq!(
            returns
                .iter()
                .map(|row| text(source, row))
                .collect::<Vec<_>>(),
            ["true"]
        );
        assert_eq!(kind(&rows, "closure").len(), 1);
        assert_eq!(kind(&rows, "async_block").len(), 1);
    }

    #[test]
    fn trait_impl_and_explicit_bool_closures_have_their_own_returns() {
        let source = "trait T { fn f() -> bool { false } } impl T for () { fn f() -> bool { true } } fn g() { let _ = || -> bool { false }; }";
        let rows = inventory(source).unwrap();
        assert_eq!(kind(&rows, "boolean_return").len(), 3);
    }

    #[test]
    fn conditional_methods_keep_untyped_callbacks_and_cfg_markers() {
        let rows = inventory("#[cfg(test)] fn f() { values.any(|v| v > 0); }").unwrap();
        assert_eq!(kind(&rows, "attribute")[0]["detail"]["path"], "cfg");
        assert_eq!(
            kind(&rows, "conditional_method")[0]["detail"]["name"],
            "any"
        );
        assert_eq!(
            kind(&rows, "closure")[0]["detail"]["explicit_bool_output"],
            false
        );
        assert_eq!(kind(&rows, "boolean_value").len(), 1);
    }

    #[test]
    fn iteration_and_exits_remain_explicit_unqualified_constructs() {
        let rows = inventory("fn f() { for x in xs {} loop { break; } while ready() {} }").unwrap();
        for name in ["for_loop", "loop", "break", "while_condition"] {
            assert_eq!(kind(&rows, name).len(), 1);
        }
    }

    #[test]
    fn invalid_rust_is_rejected_rather_than_reported_empty() {
        assert!(inventory("fn broken( {").is_err());
    }

    #[test]
    fn callable_bodies_retain_full_regions_and_async_identity() {
        let source = "trait T { fn absent(); fn provided() { if ready() {} } } impl T for () { fn absent() {} } async fn work() { if ready() {} }";
        let rows = inventory(source).unwrap();
        let bodies = kind(&rows, "function_body");
        assert_eq!(bodies.len(), 3);
        assert_eq!(
            bodies
                .iter()
                .map(|row| text(source, row))
                .collect::<Vec<_>>(),
            ["{ if ready() {} }", "{}", "{ if ready() {} }"]
        );
        assert_eq!(bodies[0]["detail"]["name"], "provided");
        assert_eq!(bodies[0]["detail"]["asynchronous"], false);
        assert_eq!(bodies[2]["detail"]["asynchronous"], true);
        assert_eq!(
            text(
                source,
                &json!({"location": bodies[2]["detail"]["signature"]})
            ),
            "async fn work()"
        );
    }

    #[test]
    fn repetition_regions_include_headers_and_entire_bodies() {
        let source = "fn f() { for x in xs { if x {} } while ready() { if other() {} } loop { if done() { break; } } }";
        let rows = inventory(source).unwrap();
        let regions = kind(&rows, "repeat_region");
        assert_eq!(
            regions
                .iter()
                .map(|row| text(source, row))
                .collect::<Vec<_>>(),
            [
                "for x in xs { if x {} }",
                "while ready() { if other() {} }",
                "loop { if done() { break; } }"
            ]
        );
        assert_eq!(regions[0]["detail"]["construct"], "for");
        assert_eq!(regions[1]["detail"]["construct"], "while");
        assert_eq!(regions[2]["detail"]["construct"], "loop");
    }

    #[test]
    fn nested_callables_have_distinct_body_boundaries() {
        let source = "fn outer() { fn inner() { if ready() {} } let _ = || { if ready() {} }; let _ = async { if ready() {} }; }";
        let rows = inventory(source).unwrap();
        let bodies = kind(&rows, "function_body");
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0]["detail"]["name"], "outer");
        assert_eq!(bodies[1]["detail"]["name"], "inner");
        assert_eq!(text(source, bodies[1]), "{ if ready() {} }");
        assert_eq!(kind(&rows, "closure").len(), 1);
        assert_eq!(kind(&rows, "async_block").len(), 1);
    }

    #[test]
    fn untyped_negation_is_retained_without_claiming_boolean_type() {
        let rows =
            inventory("fn f() { let n = !0u8; let pred = || !ready(); if !ready() {} }").unwrap();
        assert_eq!(kind(&rows, "negation").len(), 2);
        assert_eq!(kind(&rows, "if_condition").len(), 1);
    }

    #[test]
    fn slice_constructor_and_identifier_have_distinct_structural_nodes() {
        let source =
            "fn f(value: &[Record]) { let [Record::Subnet(subnet)] = value else { return }; }";
        let rows = inventory(source).unwrap();
        let row = kind(&rows, "condition_pattern")[0];
        let shape = &row["detail"]["shape"];
        assert_eq!(shape["location"], row["location"]);
        assert_eq!(shape["kind"], "slice");
        assert_eq!(shape["properties"]["open"]["text"], "[");
        assert_eq!(shape["properties"]["close"]["text"], "]");
        let constructor = &shape["children"][0];
        assert_eq!(constructor["kind"], "constructor");
        assert_eq!(constructor["properties"]["path"]["text"], "Record::Subnet");
        assert!(constructor["properties"]["self_type"].is_null());
        let identifier = &constructor["children"][0];
        assert_eq!(identifier["kind"], "identifier");
        assert_eq!(identifier["properties"]["name"]["text"], "subnet");
        assert_eq!(text(source, identifier), "subnet");
    }

    #[test]
    fn reference_and_bound_slice_rest_preserve_each_keyword_and_child() {
        let source = "fn f() { if let &[first, ref mut rest @ .., last] = value {} }";
        let rows = inventory(source).unwrap();
        let shape = &kind(&rows, "condition_pattern")[0]["detail"]["shape"];
        assert_eq!(shape["kind"], "reference");
        assert_eq!(shape["properties"]["ampersand"]["text"], "&");
        let elements = shape["children"][0]["children"].as_array().unwrap();
        assert_eq!(elements.len(), 3);
        assert_eq!(text(source, &elements[0]), "first");
        assert_eq!(text(source, &elements[2]), "last");
        let middle = &elements[1];
        assert_eq!(middle["properties"]["by_ref"]["text"], "ref");
        assert_eq!(middle["properties"]["mutable"]["text"], "mut");
        assert_eq!(middle["properties"]["at"]["text"], "@");
        assert_eq!(middle["children"][0]["kind"], "rest");
        assert_eq!(middle["children"][0]["properties"]["token"]["text"], "..");
    }

    #[test]
    fn alternative_occurrences_and_guard_keep_separate_locations() {
        let source = "fn f() { match value { | Some(x) | Some(x) if ready() => (), _ => () } }";
        let rows = inventory(source).unwrap();
        let shape = &kind(&rows, "match_pattern")[0]["detail"]["shape"];
        assert_eq!(shape["kind"], "guarded");
        assert_eq!(shape["properties"]["if"]["text"], "if");
        assert_eq!(shape["properties"]["guard"]["text"], "ready()");
        let alternatives = &shape["children"][0];
        assert_eq!(alternatives["kind"], "alternatives");
        assert_eq!(alternatives["properties"]["leading_bar"]["text"], "|");
        let items = alternatives["children"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(text(source, &items[0]), "Some(x)");
        assert_eq!(text(source, &items[1]), "Some(x)");
        assert_ne!(items[0]["location"], items[1]["location"]);
        assert_eq!(kind(&rows, "match_guard").len(), 1);
    }

    #[test]
    fn struct_fields_retain_shorthand_explicit_colon_and_rest() {
        let source = "fn f() { if let Node { ref x, y: Some(z), .. } = value {} }";
        let rows = inventory(source).unwrap();
        let shape = &kind(&rows, "condition_pattern")[0]["detail"]["shape"];
        assert_eq!(shape["kind"], "struct");
        assert_eq!(shape["properties"]["path"]["text"], "Node");
        let fields = shape["children"].as_array().unwrap();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0]["kind"], "field");
        assert_eq!(fields[0]["properties"]["member"]["text"], "x");
        assert!(fields[0]["properties"]["colon"].is_null());
        assert_eq!(
            fields[0]["children"][0]["properties"]["by_ref"]["text"],
            "ref"
        );
        assert_eq!(fields[1]["properties"]["colon"]["text"], ":");
        assert_eq!(fields[1]["children"][0]["kind"], "constructor");
        assert_eq!(fields[2]["kind"], "rest");
    }

    #[test]
    fn typed_and_qualified_constructor_keep_unresolved_type_source() {
        let source = "fn f() { let <T as Trait>::Variant(x): Option<_> = value else { return }; }";
        let rows = inventory(source).unwrap();
        let shape = &kind(&rows, "condition_pattern")[0]["detail"]["shape"];
        assert_eq!(shape["kind"], "typed");
        assert_eq!(shape["properties"]["colon"]["text"], ":");
        assert_eq!(shape["properties"]["type"]["text"], "Option<_>");
        let constructor = &shape["children"][0];
        assert_eq!(constructor["kind"], "constructor");
        assert_eq!(constructor["properties"]["self_type"]["text"], "T");
        assert!(
            constructor["properties"]["path"]["text"]
                .as_str()
                .unwrap()
                .contains("Variant")
        );
    }

    #[test]
    fn literals_ranges_paths_groups_and_opaque_forms_remain_distinct() {
        let source = "fn f() { match value { 7 => (), 0..=9 => (), crate::VALUE => (), m!() => (), const { 7 } => (), (A | B) => (), _ => () } }";
        let rows = inventory(source).unwrap();
        let patterns = kind(&rows, "match_pattern");
        let kinds = patterns
            .iter()
            .map(|row| row["detail"]["shape"]["kind"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                "literal",
                "range",
                "path",
                "macro",
                "constant_block",
                "group",
                "wildcard"
            ]
        );
        assert_eq!(
            patterns[1]["detail"]["shape"]["properties"]["start"]["text"],
            "0"
        );
        assert_eq!(
            patterns[1]["detail"]["shape"]["properties"]["operator"]["text"],
            "..="
        );
        assert_eq!(
            patterns[1]["detail"]["shape"]["properties"]["end"]["text"],
            "9"
        );
        for index in [3, 4] {
            assert!(
                patterns[index]["detail"]["shape"]["children"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(kind(&rows, "macro").len(), 1);
    }

    #[test]
    fn pattern_unicode_comments_and_outer_attributes_keep_exact_bytes() {
        let source = "\u{feff}#!/usr/bin/env rust\r\n#[cfg(any())] fn f() { let [Some(ü), /* comment */ rest @ ..] = value else { return }; }\r\n";
        let rows = inventory(source).unwrap();
        let shape = &kind(&rows, "condition_pattern")[0]["detail"]["shape"];
        let constructor = &shape["children"][0];
        assert!(constructor["attributes"].as_array().unwrap().is_empty());
        assert_eq!(text(source, kind(&rows, "attribute")[0]), "#[cfg(any())]");
        let identifier = &constructor["children"][0];
        assert_eq!(text(source, identifier), "ü");
        let bytes = &identifier["location"]["bytes"];
        assert_eq!(bytes[1].as_u64().unwrap() - bytes[0].as_u64().unwrap(), 2);
        assert_eq!(identifier["location"]["span"][0], 2);
    }

    #[test]
    fn unparsed_pattern_tokens_are_preserved_without_expansion_or_children() {
        let source = "fn f() { if let box Some(x) = value {} }";
        let rows = inventory(source).unwrap();
        let shape = &kind(&rows, "condition_pattern")[0]["detail"]["shape"];
        assert_eq!(shape["kind"], "unparsed");
        assert_eq!(shape["properties"]["expression"]["text"], "box Some(x)");
        assert!(shape["children"].as_array().unwrap().is_empty());
    }
}
