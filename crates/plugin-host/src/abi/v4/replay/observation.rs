//! Per-operation numbering, graph descriptors and byte-exact signature placement.
use super::*;
#[derive(Default)]
pub(super) struct Signatures {
    pub(super) descriptors: Vec<Descriptor>,
    pub(super) placed: BTreeSet<usize>,
    // Longest first, with the number assigned at its first observation.
    pub(super) values: Vec<(usize, Zeroizing<Vec<u8>>)>,
    pub(super) raw: Vec<Zeroizing<Vec<u8>>>,
    pub(super) mismatch: bool,
    pub(super) signed_create_result: bool,
}
impl Signatures {
    pub(super) fn observe(&mut self, value: &[u8]) {
        if value.is_empty() || self.values.iter().any(|(_, s)| **s == value) {
            return;
        }
        let id = self.values.len() + 1;
        let i = self.values.partition_point(|(_, s)| s.len() >= value.len());
        self.values.insert(i, (id, Zeroizing::new(value.to_vec())));
    }
    pub(super) fn contains(&self, data: &[u8]) -> bool {
        self.values
            .iter()
            .any(|(_, s)| memchr::memmem::find(data, s).is_some())
    }
    // Reserve longer values first, even if a shorter one starts at an earlier offset.
    pub(super) fn spans(&self, bytes: &[u8], percent: bool) -> BTreeMap<usize, (usize, usize)> {
        let mut spans: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (index, (_, value)) in self.values.iter().enumerate() {
            let mut offset = 0;
            while offset < bytes.len() {
                if !percent {
                    let Some(skip) = memchr::memmem::find(&bytes[offset..], value) else {
                        break;
                    };
                    offset += skip;
                }
                if let Some((_, &(end, _))) = spans.range(..=offset).next_back()
                    && offset < end
                {
                    offset = end;
                    continue;
                }
                let tail = &bytes[offset..];
                let len = if percent {
                    spelling(tail, value)
                } else {
                    Some(value.len())
                };
                if let Some(n) = len
                    && spans.range(offset..offset + n).next().is_none()
                {
                    spans.insert(offset, (offset + n, index));
                    offset += n;
                } else {
                    offset += 1;
                }
            }
        }
        spans
    }
    pub(super) fn data_part(&self, bytes: &[u8]) -> Part {
        let mut chunks = Vec::new();
        let mut offset = 0;
        for (start, (end, index)) in self.spans(bytes, false) {
            if offset < start {
                chunks.push(Atom::Sha256(digest(&bytes[offset..start])));
            }
            chunks.push(Atom::Value(self.values[index].0));
            offset = end;
        }
        if offset < bytes.len() || chunks.is_empty() {
            chunks.push(Atom::Sha256(digest(&bytes[offset..])));
        }
        if chunks.len() == 1 {
            Part::Atom(chunks.pop().unwrap())
        } else {
            Part::Fragments(chunks)
        }
    }
    pub(super) fn matches(&self, actual: &[u8], mut expected: &[u8], percent: bool) -> bool {
        if contains_signature_marker(actual) {
            return false;
        }
        let mut offset = 0;
        for (start, (end, index)) in self.spans(actual, percent) {
            let Some((number, style, tail)) = expected
                .strip_prefix(&actual[offset..start])
                .and_then(marker)
            else {
                return false;
            };
            let (id, value) = &self.values[index];
            if number != *id || style != suffix(&actual[start..end], value).as_slice() {
                return false;
            }
            expected = tail;
            offset = end;
        }
        &actual[offset..] == expected
    }
    pub(super) fn project_field(&mut self, text: &str, query: bool) -> Result<Option<String>> {
        self.render(text.as_bytes(), query)?
            .map(String::from_utf8)
            .transpose()
            .map_err(Into::into)
    }
    pub(super) fn render(&mut self, bytes: &[u8], query: bool) -> Result<Option<Vec<u8>>> {
        ensure!(
            !contains_signature_marker(bytes),
            "literal signature marker in instruction"
        );
        let spans = self.spans(bytes, query);
        if spans.is_empty() {
            return Ok(None);
        }
        ensure!(
            !self.mismatch,
            "secret_leak: unmatched signature descriptor"
        );
        let mut out = Vec::new();
        let mut pos = 0;
        for (start, (end, index)) in spans {
            let (id, value) = &self.values[index];
            self.placed.insert(*id);
            out.extend_from_slice(&bytes[pos..start]);
            out.extend_from_slice(spelling::MARK);
            out.push(b'_');
            out.extend_from_slice(id.to_string().as_bytes());
            out.extend(suffix(&bytes[start..end], value));
            pos = end;
        }
        out.extend_from_slice(&bytes[pos..]);
        // A literal suffix immediately following a signature must not masquerade as its spelling.
        self.mismatch |= !self.matches(bytes, &out, query);
        Ok(Some(out))
    }
    pub(super) fn headers(&self, a: &types::Headers, b: &types::Headers) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        a.iter().all(|(k, vs)| {
            let Some((name, want)) = b
                .iter()
                .find(|(n, _)| self.matches(k.as_bytes(), n.as_bytes(), false))
            else {
                return false;
            };
            !contains_signature_marker(
                &crate::abi::v4::scan::decoded(k.as_bytes()).to_ascii_uppercase(),
            ) && seen.insert(name)
                && vs.len() == want.len()
                && vs
                    .iter()
                    .zip(want)
                    .all(|(x, y)| self.matches(x.as_bytes(), y.as_bytes(), false))
        })
    }
    pub(super) fn matches_request(&self, a: &HttpRequest, b: &HttpRequest) -> bool {
        let (path, query) = a
            .url
            .split_once('?')
            .map_or((a.url.as_str(), None), |(p, q)| (p, Some(q)));
        let (want_path, want_query) = b
            .url
            .split_once('?')
            .map_or((b.url.as_str(), None), |(p, q)| (p, Some(q)));
        self.matches(a.method.as_bytes(), b.method.as_bytes(), false)
            && self.matches(path.as_bytes(), want_path.as_bytes(), false)
            && match (query, want_query) {
                (Some(q), Some(w)) => self.matches(q.as_bytes(), w.as_bytes(), true),
                (None, None) => true,
                _ => false,
            }
            && self.headers(&a.headers, &b.headers)
            && self.matches(&a.body, &b.body, spelling::form(a))
    }
    pub(super) fn compute(
        &mut self,
        expected: Option<&[Descriptor]>,
        nodes: &[Node],
        secret: bool,
        value: &[u8],
    ) {
        if secret
            || nodes
                .iter()
                .flat_map(|n| n.operands.iter().chain(&n.key))
                .any(|op| matches!(op, Operand::Data(data) if self.contains(data)))
        {
            if value.is_empty() {
                return;
            }
            let index = self
                .values
                .iter()
                .find(|(_, v)| **v == value)
                .map_or(self.values.len(), |(id, _)| id - 1);
            if let Some(expected) = expected {
                if !expected
                    .get(index)
                    .is_some_and(|d| d.matches(nodes, |data| self.data_part(data)))
                {
                    self.mismatch = true;
                }
            } else {
                match Descriptor::observe(nodes, |data| self.data_part(data)) {
                    Some(d) if index == self.descriptors.len() => self.descriptors.push(d),
                    Some(d) if self.descriptors.get(index) == Some(&d) => (),
                    _ => self.mismatch = true,
                }
            }
            self.observe(value);
            if let Some(raw) =
                crate::abi::v4::crypto::unencoded_result(value, &nodes.last().unwrap().encoding)
                && !self.raw.contains(&raw)
            {
                self.raw.push(raw);
            }
        }
    }
}
