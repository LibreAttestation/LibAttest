When constructing a PkixAttestation the generic API can be used where a flat list of measurements is given to the
Attester. In this case, the Attester will sort Measurements into a single Platform Entity, a single Transaction Entity,
and a single Key Entity according to its PkixAttestation attribute type.

For more advanced control of the PkixAttestation object, in particular to create a PkixAttestation containing more than
one of a certain Entity type,
the ____ must be used.