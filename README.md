# CLEFIA `S1` S-Box Boolean Circuits: 106 Gates (32 ANDs) & Depth-14..19 AND-Depth-4 Frontier

Exhaustively verified straight-line Boolean circuits strictly over the 2-input gate basis `{AND, XOR, XNOR}` (zero `NOT` gates, zero dead gates) implementing the **CLEFIA `S1` S-box** (RFC 6114 / ISO/IEC 29192-2).

## Headline Results

| Circuit | Total Gates | AND | XOR | XNOR | NOT | Gate Depth | AND-Depth | Architecture |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **`clefia_s1_a32_ad7_g106_gd23`** | **106** | **32** | 54 | 20 | 0 | **23** | 7 | Smallest total gate count in this release (32-AND basis-changing $\mathbb{F}_{2^4}$ inverter + 25-XOR AD4) |
| **`clefia_s1_a33_ad4_g108_gd19`** | **108** | 33 | 63 | 12 | 0 | **19** | **4** | Smallest AND-depth-4 circuit in this release (25-XOR AD4) |
| **`clefia_s1_a33_ad4_g109_gd18`** | **109** | 33 | 63 | 13 | 0 | **18** | **4** | Low-depth AND-depth 4 (25-XOR AD4) |
| **`clefia_s1_a33_ad4_g111_gd17`** | **111** | 33 | 64 | 14 | 0 | **17** | **4** | Low-depth AND-depth 4 |
| **`clefia_s1_a33_ad4_g112_gd16`** | **112** | 33 | 65 | 14 | 0 | **16** | **4** | Low-depth AND-depth 4 |
| **`clefia_s1_a33_ad4_g119_gd15`** | **119** | 33 | 70 | 16 | 0 | **15** | **4** | Low-depth AND-depth 4 (`d = 15`, 33 ANDs) |
| **`clefia_s1_a38_ad4_g125_gd14`** | **125** | 38 | 77 | 10 | 0 | **14** | **4** | Ultra-shallow AND-depth 4 (`d = 14`) |

All seven circuits are provided in both JSON (`circuits/*.json`) and straight-line program (`circuits/*.slp`) formats and pass exhaustive 256/256 verification against the official RFC 6114 `S1` table. No claim of proven lower-bound optimality is made; table notes describe the trade-offs among the released circuits.

## Algebraic Specification & Bit Order

Per RFC 6114 Section 2.2.3 (Shirai et al., FSE 2007), CLEFIA `S1` is defined via multiplicative inversion in $\mathbb{F}_{2^8} = \mathbb{F}_2[x]/(x^8+x^4+x^3+x^2+1)$ (`0x11D`) wrapped in input and output $\mathbb{F}_2$-affine maps. Over the standard AES field $\mathbb{F}_{2^8} = \mathbb{F}_2[x]/(x^8+x^4+x^3+x+1)$ (`0x11B`), `S1` satisfies the exact identity:

$$S_1(x) = L_{\text{out}}\big((L_{\text{in}}(x) \oplus \texttt{0x62})^{-1}\big) \oplus \texttt{0x69}, \qquad 0^{-1} := 0,$$

where the LSB-first basis images of $L_{\text{in}}$ are `(0x01, 0x26, 0x68, 0xA6, 0x97, 0xEE, 0x75, 0xA4)` and those of $L_{\text{out}}$ are `(0xE3, 0x82, 0x8D, 0x81, 0x26, 0x45, 0xD9, 0x2D)`. Sanity points: `S1[0x00] = 0x6C`, `S1[0x01] = 0xDA`, `S1[0x5A] = 0x69`, `S1[0xFF] = 0x1D`.

- **Bit convention:** MSB-first (`x0` = bit 7, ..., `x7` = bit 0; `y0` = bit 7, ..., `y7` = bit 0), matching NIST `usnistgov/Circuits`.
- **Gate basis:** Strictly 2-input `AND`, `XOR`, and `XNOR` (`~ (a ^ b)`), with `0` unary `NOT` gates.

## Literature Context

- **Shirai, Shibutani, Akishita, Moriai & Iwata (FSE 2007) / RFC 6114 / ISO/IEC 29192-2:** Specification of the CLEFIA block cipher and its inversion-based `S1` S-box.
- **Boyar & Peralta (SEA 2010, *"A new combinational logic minimization technique with applications to cryptology"*; ePrint 2011/332 / SEC 2012, *"A small depth-16 circuit for the AES S-box"*); Boyar, Matthews & Peralta (J. Cryptology 26(2), 2013):** Introduced the canonical 32-AND composite-field $\mathbb{F}_{2^8}$ inversion architecture (9-AND $\mathbb{F}_{2^4}$ multipliers + 5-AND $\mathbb{F}_{2^4}$ inverter wrapped in optimized top/bottom linear layers), achieving 113–115 total gates (32 ANDs) and a depth-16 128-gate circuit for the AES S-box. Because CLEFIA `S1` is affine-equivalent to $\mathbb{F}_{2^8}$ inversion (building on Canright's CHES 2005 tower-field inversion line), our circuits adapt that 32-AND / 33-AND tower-field framework to CLEFIA `S1`'s specific affine layers.
- **Maximov & Ekdahl (TCHES 2019(4), pp. 91–125; ePrint 2019/802):** Published smaller and lower-depth AES S-box circuits with both explicit 2-input gate counts (`XOR/XNOR/AND/NAND/OR/NOR` and MUX variants) and ASIC Gate Equivalents (GE). Those circuits target AES rather than CLEFIA `S1`, so their linear layers do not carry over directly.
- **CLEFIA-specific hardware works (Sony 2007/2011 technical reports; Sugawara et al., ISCAS 2008; Akishita & Hiwatari, SAC 2011):** Report compact standard-cell ASIC Gate Equivalent (GE) realizations of CLEFIA `S1` (~220 GE) rather than explicit 2-input `{AND, XOR, XNOR}` straight-line programs.
- Neither NIST `usnistgov/Circuits` nor `Joe-b-20/xor-circuit-research` currently includes CLEFIA `S1` S-box circuits.

## Reproducibility & Verification

```bash
sha256sum -c SHA256SUMS
python3 verify_clefia_s1.py
```

## License

MIT License. See `LICENSE`.
