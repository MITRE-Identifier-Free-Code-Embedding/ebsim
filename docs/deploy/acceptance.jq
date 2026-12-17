def advertised($model): any(.data[]; .id == $model);

def norm2: map(. * .) | add;

def vector:
  type == "array" and length == 1024 and
  all(.[]; type == "number" and isfinite) and
  (norm2 as $n | $n > 0.998 and $n < 1.002);

def embeddings($count):
  (.data | type == "array" and length == $count and all(.[]; .embedding | vector)) and
  ([.data[].index] == [range($count)]);

def summary:
  [.[] | select(.recordType == "summary")] as $summaries |
  if any(.[]; .recordType == "error") or ($summaries | length) != 1
  then null else $summaries[0] end;

def published: summary | .identity.server.verdict == "published";

def ingested($cuts):
  published and (summary | .ingestedFunctions == 1 and .cutInputs == $cuts);

def squared_distance($a; $b):
  [range($a | length) as $i | ($a[$i] - $b[$i]) | . * .] | add;

def matches_order($first; $second; $noise):
  embeddings(2) and ($first | embeddings(1)) and ($second | embeddings(1)) and
  ($first.data[0].embedding) as $a | ($second.data[0].embedding) as $b |
  squared_distance($a; $b) > $noise and
  squared_distance(.data[0].embedding; $a) <= $noise and
  squared_distance(.data[1].embedding; $b) <= $noise;

def separates_suffixes($noise):
  $noise > 0 and length == 3 and all(.[]; embeddings(1)) and
  (map(.data[0].embedding)) as [$a, $b, $cut] |
  squared_distance($a; $b) > $noise and
  squared_distance($a; $cut) > $noise and
  squared_distance($b; $cut) > $noise;

# Input is [route A, route B, independent full A, independent full B, independent cut].
def favors_full($noise):
  $noise > 0 and length == 5 and all(.[]; embeddings(1)) and
  (map(.data[0].embedding)) as [$a, $b, $full_a, $full_b, $cut] |
  squared_distance($a; $full_a) + $noise < squared_distance($a; $cut) and
  squared_distance($b; $full_b) + $noise < squared_distance($b; $cut);

# Evidence is an integer from usage.prompt_tokens or validated server-side counts.
def near_limit($expected; $previous):
  $expected == ($expected | floor) and
  $expected >= 32760 and $expected <= 32767 and $expected > $previous and
  . == $expected;

# The observer hashes the input actually sent. Derive expected_sha256 independently.
def transmitted($case; $mode):
  (.actual_sha256 | type == "string" and test("^[a-f0-9]{64}$")) and
  .actual_sha256 == .expected_sha256 and
  ((.expected_bytes | type == "number") and .expected_bytes > 0) and
  .actual_bytes == .expected_bytes and
  ((.sent_tokens | type == "number") and .sent_tokens > 0 and .sent_tokens <= 32767) and
  ((.source_tokens | type == "number") and .source_tokens >= .sent_tokens) and
  if $case == "within" then
    .source_tokens >= 32760 and .source_tokens <= 32767 and
    if $mode == "full" then .tail_present == true and .sent_tokens == .source_tokens
    elif $mode == "byte-cut" then .tail_present == false and .actual_bytes <= 32765
    else false end
  elif $case == "over" then
    .source_tokens > 32768 and .tail_present == false and
    (($mode == "token-cut" and .sent_tokens == 32767) or
      ($mode == "byte-cut" and .actual_bytes <= 32765))
  else false end;
