// Appended only to the archived backend.rs used by the decision collector.
#[cfg(test)]
mod minimized_probe {
    use super::*;
    use hickory_resolver::proto::rr::DNSClass;

    #[test]
    fn one_translation() {
        let case = std::env::var("TDNS_MINIMIZED_CASE").unwrap();
        let name = Name::from_ascii("absent.lab.example.com.").unwrap();
        let mut key = Key {
            route: 0,
            generation: 0,
            query: Query::query(name.clone(), RecordType::A),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let mut negative = Query::query(name, RecordType::NS);
        let mut code = ResponseCode::NXDomain;
        let expected = match case.as_str() {
            "exact" => {
                key.query = negative.clone();
                code = ResponseCode::NoError;
                Some(code)
            }
            "nodata" => {
                code = ResponseCode::NoError;
                None
            }
            "nx" => Some(code),
            "type" => {
                negative.set_query_type(RecordType::AAAA);
                None
            }
            "owner" => {
                negative.set_name(Name::from_ascii("z.lab.example.com.").unwrap());
                None
            }
            "class" => {
                negative.set_query_class(DNSClass::CH);
                None
            }
            "timeout" => None,
            _ => panic!("unknown translation case"),
        };
        let error = if case == "timeout" {
            println!("input timeout");
            NetError::Timeout
        } else {
            println!(
                "input {} {} {} {} {} {} {}",
                key.query.name(),
                key.query.query_type(),
                key.query.query_class(),
                negative.name(),
                negative.query_type(),
                negative.query_class(),
                u16::from(code)
            );
            NetError::from(NoRecords::new(negative, code))
        };
        let result = translate_iterative(&key, error);
        if let Some(rcode) = expected {
            let message = result.unwrap();
            assert_eq!(message.metadata.response_code, rcode);
            assert_eq!(message.queries, vec![key.query]);
            assert!(message.answers.is_empty() && message.authorities.is_empty());
        } else {
            assert!(matches!(result, Err(Failure::Upstream)));
        }
        println!("minimized case={case} expected={expected:?}");
    }
}
