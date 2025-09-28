
/*
 * ReportedEntity ::= SEQUENCE {
 *   entityType         OBJECT IDENTIFIER,
 *   reportedAttributes SEQUENCE SIZE (1..MAX) OF ReportedAttribute
 * }
 */

struct ReportedEntity {
 entityType: oid,
 reportedAttributes: [ReportedAttribute]
}

// Supported OIDs
// Should probably also have a way to specify additional ones via a config file.

// id-pkix-attest                    OBJECT IDENTIFIER ::= { 1 2 3 999 }
// id-pkix-attest-entity-type        OBJECT IDENTIFIER ::= { id-pkix-attest 0 }
// id-pkix-attest-entity-transaction OBJECT IDENTIFIER ::= { id-pkix-attest-entity-type 0 }
// id-pkix-attest-entity-platform    OBJECT IDENTIFIER ::= { id-pkix-attest-entity-type 1 }
// id-pkix-attest-entity-key         OBJECT IDENTIFIER ::= { id-pkix-attest-entity-type 2 }

pub(crate) const id_pkix_attest:                    ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.999");
pub(crate) const id_pkix_attest-entity_type:        ObjectIdentifier = id_pkix_attest + ObjectIdentifier::new_unwrap("0");
pub(crate) const id_pkix_attest_entity_transaction: ObjectIdentifier = id_pkix_attest_entity_type + ObjectIdentifier::new_unwrap("0");
pub(crate) const id_pkix_attest_entity_platform:    ObjectIdentifier = id_pkix_attest_entity_type + ObjectIdentifier::new_unwrap("1");
pub(crate) const id_pkix_attest_entity_key:         ObjectIdentifier = id_pkix_attest_entity_type + ObjectIdentifier::new_unwrap("2");

this won't compile -- why no compile errors???? !!!!!!!
Clearly this mod is not build built.
