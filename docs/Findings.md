# Findings

## Go

- Go URL parser URL automatically url decodes parts of the url which **do not
  need to be a valid string**, but this can cause crashes in other programming
  languages like rust
