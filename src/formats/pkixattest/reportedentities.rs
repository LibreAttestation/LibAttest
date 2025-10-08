
use crate::formats::pkixattest::reportedattributes;


// Supported OIDs
// Should probably also have a way to specify additional ones via a config file.

// id-pkix-attest                    OBJECT IDENTIFIER ::= { 1 2 3 999 }
// id-pkix-attest-entity-type        OBJECT IDENTIFIER ::= { id-pkix-attest 0 }
// id-pkix-attest-entity-transaction OBJECT IDENTIFIER ::= { id-pkix-attest-entity-type 0 }
// id-pkix-attest-entity-platform    OBJECT IDENTIFIER ::= { id-pkix-attest-entity-type 1 }
// id-pkix-attest-entity-key         OBJECT IDENTIFIER ::= { id-pkix-attest-entity-type 2 }


// pub(crate) const ID_PKIX_ATTEST:                    ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.999");
// pub(crate) const ID_PKIX_ATTEST_ENTITY_TYPE:        ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.999.0");
// pub(crate) const ID_PKIX_ATTEST_ENTITY_TRANSACTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.999.0.0");
// pub(crate) const ID_PKIX_ATTEST_ENTITY_PLATFORM:    ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.999.0.1");
// pub(crate) const ID_PKIX_ATTEST_ENTITY_KEY:         ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.999.0.2");

/*
 * ReportedEntity ::= SEQUENCE {
 *   entityType         OBJECT IDENTIFIER,
 *   reportedAttributes SEQUENCE SIZE (1..MAX) OF ReportedAttribute
 * }
 */
