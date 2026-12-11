# SQLI Dataset — Feature Dictionary

- **Source File:** `data/raw/sqli/SQLI_Dataset.csv`
- **SHA-256:** `47c62d0e4feddaa56132ce459cf5bbc8d170427212b01208ab784fce0d21ed03`
- **Dimensions:** `47,463` rows x `19` columns (`18` numeric features + `1` binary label)
- **Important Scope Note:** Contains pre-engineered numeric query features only (no raw SQL strings; no TF-IDF).

| # | Raw Column | Standardized Name | Role | Dtype | Unique | Description |
| :-: | :--- | :--- | :--- | :--- | :-: | :--- |
| 1 | `no_letter` | `no_letter` | engineered_numeric_feature | `int64` | 159 | Count of alphabetic characters in the SQL query |
| 2 | `no_digit` | `no_digit` | engineered_numeric_feature | `int64` | 72 | Count of numeric digit characters in the SQL query |
| 3 | `no_special _char` | `no_special_char` | engineered_numeric_feature | `int64` | 63 | Count of special non-alphanumeric symbols |
| 4 | `no_keyword` | `no_keyword` | engineered_numeric_feature | `int64` | 21 | Count of SQL reserved keywords detected |
| 5 | `length` | `query_length` | engineered_numeric_feature | `int64` | 264 | Total character length of the SQL query string |
| 6 | `entropy` | `query_entropy` | engineered_numeric_feature | `float64` | 21,899 | Shannon entropy measuring character randomness/complexity |
| 7 | `no_semicolon` | `no_semicolon` | engineered_numeric_feature | `int64` | 2 | Count of semicolon (;) statement terminators |
| 8 | `no_single_ qout` | `no_single_quote` | engineered_numeric_feature | `int64` | 14 | Count of single quotation marks (') |
| 9 | `no_double_ qout` | `no_double_quote` | engineered_numeric_feature | `int64` | 10 | Count of double quotation marks (") |
| 10 | `no_percentage` | `no_percentage` | engineered_numeric_feature | `int64` | 8 | Count of percentage (%) wildcard characters |
| 11 | `whit_ space` | `no_whitespace` | engineered_numeric_feature | `int64` | 77 | Count of whitespace characters |
| 12 | `no_punctuation` | `no_punctuation` | engineered_numeric_feature | `int64` | 28 | Count of punctuation symbols |
| 13 | `no_logical _operat` | `no_logical_operator` | engineered_numeric_feature | `int64` | 9 | Count of SQL logical operators |
| 14 | `no_operat` | `no_operator` | engineered_numeric_feature | `int64` | 20 | Count of comparison/arithmetic operators |
| 15 | `no_or` | `no_or` | engineered_numeric_feature | `int64` | 9 | Count of OR keyword occurrences (classic tautology signal) |
| 16 | `no_and` | `no_and` | engineered_numeric_feature | `int64` | 6 | Count of AND keyword occurrences |
| 17 | `no_comment` | `no_comment` | engineered_numeric_feature | `int64` | 2 | Count of SQL comment delimiters (--, /*, #) |
| 18 | `no_null Value in the SQL Query` | `no_null_value` | engineered_numeric_feature | `int64` | 11 | Count of NULL keyword/value occurrences |
| 19 | `label` | `label` | target | `int8` | 2 | Binary target: 0 = Normal query, 1 = Malicious SQL Injection |
