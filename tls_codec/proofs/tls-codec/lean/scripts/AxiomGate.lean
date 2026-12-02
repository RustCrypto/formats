import TlsCodec
import TlsCodec.Tools.AxiomGate

/-! Axiom whitelist gate: run `lake env lean scripts/AxiomGate.lean` after `lake build`; an
error means a theorem of `TlsCodec.Verification` uses an axiom not listed in
`scripts/axiom_whitelist.txt`. -/

#axiom_gate "TlsCodec.Verification" "scripts/axiom_whitelist.txt"
