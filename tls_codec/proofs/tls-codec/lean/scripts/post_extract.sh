#!/bin/sh
# WORKAROUND (aeneas bug), run once after each extraction. aeneas destructures
# `T::tls_deserialize::<Take<&mut R>>(&mut sub)` (the 9 `std` vector deserializers) as
# returning a backward function `Take R → Take R`, which the generic trait field does not
# return. Parametricity in `R` makes it the identity, so bind it as such.
f="$(dirname "$0")/../TlsCodec/Extraction/Funs.lean"
pat='^    let (r, sub, tls_deserialize_back) ←$'
n=$(grep -c "$pat" "$f")
[ "$n" = 9 ] || { echo "post_extract.sh: expected 9 sites in $f, found $n" >&2; exit 1; }
sed -i "s/$pat/    let tls_deserialize_back := fun (x : core.io.util.Take R) => x\n    let (r, sub) ←/" "$f"
