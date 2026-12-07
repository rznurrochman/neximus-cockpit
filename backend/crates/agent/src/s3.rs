//! A small S3-compatible client (AWS SigV4): PUT (multipart above 64 MiB), GET to a file, ListObjectsV2, DELETE.
//! Works with AWS, Cloudflare R2, Backblaze B2, Wasabi and MinIO (path-style or virtual-host addressing).
use crate::sys::R;
use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const PART: usize = 64 * 1024 * 1024;
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone)]
pub struct S3 {
    /// scheme://host[:port] without a trailing slash
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub path_style: bool,
    client: reqwest::Client,
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac key");
    m.update(data.as_bytes());
    m.finalize().into_bytes().to_vec()
}

pub fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// RFC 3986 percent-encoding as SigV4 wants it (`keep_slash` for paths).
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || "-_.~".contains(c) || (keep_slash && c == '/') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The pieces of a request that are signed.
pub struct ToSign<'a> {
    pub method: &'a str,
    /// already encoded path ("/bucket/key")
    pub path: &'a str,
    /// (name, value) unencoded; sorted by the signer
    pub query: &'a [(String, String)],
    /// lower-case header names with their values (must include host and x-amz-date)
    pub headers: &'a [(String, String)],
    pub payload_sha: &'a str,
    pub amz_date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

/// AWS Signature Version 4: the Authorization header value.
pub fn authorization(t: &ToSign, access_key: &str, secret_key: &str) -> String {
    let mut q: Vec<(String, String)> = t.query.iter().map(|(k, v)| (uri_encode(k, false), uri_encode(v, false))).collect();
    q.sort();
    let canonical_query = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let mut h: Vec<(String, String)> = t.headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.split_whitespace().collect::<Vec<_>>().join(" "))).collect();
    h.sort();
    let canonical_headers: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = h.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical = format!("{}\n{}\n{}\n{}\n{}\n{}", t.method, t.path, canonical_query, canonical_headers, signed_headers, t.payload_sha);
    let date = &t.amz_date[..8];
    let scope = format!("{date}/{}/{}/aws4_request", t.region, t.service);
    let to_sign = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{}", t.amz_date, sha_hex(canonical.as_bytes()));
    let k_date = hmac(format!("AWS4{secret_key}").as_bytes(), date);
    let k_region = hmac(&k_date, t.region);
    let k_service = hmac(&k_region, t.service);
    let k_signing = hmac(&k_service, "aws4_request");
    let sig = hex::encode(hmac(&k_signing, &to_sign));
    format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}")
}

fn amz_now() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (y, mo, d, h, mi, s) = cockpit_proto::fullbackup::civil(t);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// Values between <tag> and </tag> (simple XML of S3 answers), entities decoded.
pub fn xml_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(xml_unescape(&after[..j]));
        rest = &after[j + close.len()..];
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&")
}

/// (key, size) of every <Contents> in a ListObjectsV2 page.
pub fn parse_list(xml: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for block in xml.split("<Contents>").skip(1) {
        let block = block.split("</Contents>").next().unwrap_or("");
        let key = xml_values(block, "Key").into_iter().next();
        let size = xml_values(block, "Size").into_iter().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if let Some(k) = key {
            out.push((k, size));
        }
    }
    out
}

impl S3 {
    pub fn new(endpoint: &str, region: &str, bucket: &str, access_key: &str, secret_key: &str, path_style: bool) -> R<S3> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(1800))
            .user_agent(concat!("neximus-cockpit/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(S3 {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            region: if region.is_empty() { "us-east-1".into() } else { region.to_string() },
            bucket: bucket.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            path_style,
            client,
        })
    }

    /// (url without query, host header, signed path)
    fn target(&self, key: &str) -> (String, String, String) {
        let (scheme, host) = self.endpoint.split_once("://").unwrap_or(("https", &self.endpoint));
        let key_path = uri_encode(key, true);
        if self.path_style {
            let path = format!("/{}/{}", self.bucket, key_path);
            (format!("{scheme}://{host}{path}"), host.to_string(), path)
        } else {
            let vhost = format!("{}.{host}", self.bucket);
            let path = format!("/{key_path}");
            (format!("{scheme}://{vhost}{path}"), vhost, path)
        }
    }

    async fn send(&self, method: reqwest::Method, key: &str, query: &[(String, String)], body: Vec<u8>, extra: &[(String, String)]) -> R<reqwest::Response> {
        let (url, host, path) = self.target(key);
        let payload = if body.is_empty() { EMPTY_SHA.to_string() } else { sha_hex(&body) };
        let date = amz_now();
        let mut headers = vec![("host".to_string(), host), ("x-amz-content-sha256".to_string(), payload.clone()), ("x-amz-date".to_string(), date.clone())];
        headers.extend(extra.iter().cloned());
        let auth = authorization(
            &ToSign { method: method.as_str(), path: &path, query, headers: &headers, payload_sha: &payload, amz_date: &date, region: &self.region, service: "s3" },
            &self.access_key,
            &self.secret_key,
        );
        let qs = query.iter().map(|(k, v)| format!("{}={}", uri_encode(k, false), uri_encode(v, false))).collect::<Vec<_>>().join("&");
        let url = if qs.is_empty() { url } else { format!("{url}?{qs}") };
        let mut req = self.client.request(method, &url).header("authorization", auth);
        for (k, v) in &headers {
            if k != "host" {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        let mut last = String::new();
        // one retry on network errors (the body is in memory)
        for attempt in 0..3 {
            match req.try_clone().ok_or("request not clonable")?.body(body.clone()).send().await {
                Ok(r) => return Ok(r),
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(Duration::from_secs(2 << attempt)).await;
                }
            }
        }
        Err(format!("S3 {key}: {last}"))
    }

    async fn expect_ok(r: reqwest::Response, what: &str) -> R<String> {
        let status = r.status();
        let text = r.text().await.unwrap_or_default();
        if !status.is_success() {
            let code = xml_values(&text, "Code").into_iter().next().unwrap_or_default();
            let msg = xml_values(&text, "Message").into_iter().next().unwrap_or_default();
            return Err(format!("S3 {what}: HTTP {} {code} {msg}", status.as_u16()).trim().to_string());
        }
        Ok(text)
    }

    pub async fn put_bytes(&self, key: &str, data: Vec<u8>) -> R<()> {
        let r = self.send(reqwest::Method::PUT, key, &[], data, &[]).await?;
        Self::expect_ok(r, key).await.map(|_| ())
    }

    /// Upload a file: one PUT up to PART bytes, multipart above (aborted on failure).
    pub async fn put_file(&self, key: &str, path: &Path) -> R<u64> {
        let size = tokio::fs::metadata(path).await.map_err(|e| format!("{}: {e}", path.display()))?.len();
        let mut f = tokio::fs::File::open(path).await.map_err(|e| format!("{}: {e}", path.display()))?;
        if size as usize <= PART {
            let mut buf = Vec::with_capacity(size as usize);
            f.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            self.put_bytes(key, buf).await?;
            return Ok(size);
        }
        let q = vec![("uploads".to_string(), String::new())];
        let r = self.send(reqwest::Method::POST, key, &q, vec![], &[]).await?;
        let text = Self::expect_ok(r, key).await?;
        let upload_id = xml_values(&text, "UploadId").into_iter().next().ok_or("S3: no UploadId in the answer")?;
        let res = self.upload_parts(key, &upload_id, &mut f).await;
        match res {
            Ok(etags) => {
                let mut xml = String::from("<CompleteMultipartUpload>");
                for (i, e) in etags.iter().enumerate() {
                    xml.push_str(&format!("<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>", i + 1, e));
                }
                xml.push_str("</CompleteMultipartUpload>");
                let q = vec![("uploadId".to_string(), upload_id.clone())];
                let r = self.send(reqwest::Method::POST, key, &q, xml.into_bytes(), &[]).await?;
                let text = Self::expect_ok(r, key).await?;
                if text.contains("<Error>") {
                    return Err(format!("S3 {key}: {}", xml_values(&text, "Message").join(" ")));
                }
                Ok(size)
            }
            Err(e) => {
                let q = vec![("uploadId".to_string(), upload_id)];
                let _ = self.send(reqwest::Method::DELETE, key, &q, vec![], &[]).await;
                Err(e)
            }
        }
    }

    async fn upload_parts(&self, key: &str, upload_id: &str, f: &mut tokio::fs::File) -> R<Vec<String>> {
        let mut etags = Vec::new();
        let mut n = 1u32;
        loop {
            let mut buf = Vec::with_capacity(PART);
            let mut chunk = f.take(PART as u64);
            chunk.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            if buf.is_empty() {
                break;
            }
            let len = buf.len();
            let q = vec![("partNumber".to_string(), n.to_string()), ("uploadId".to_string(), upload_id.to_string())];
            let r = self.send(reqwest::Method::PUT, key, &q, buf, &[]).await?;
            let etag = r.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
            Self::expect_ok(r, key).await?;
            etags.push(etag.ok_or("S3: part without ETag")?);
            n += 1;
            if len < PART {
                break;
            }
        }
        Ok(etags)
    }

    pub async fn get_bytes(&self, key: &str) -> R<Vec<u8>> {
        let r = self.send(reqwest::Method::GET, key, &[], vec![], &[]).await?;
        let status = r.status();
        if !status.is_success() {
            return Err(format!("S3 {key}: HTTP {}", status.as_u16()));
        }
        r.bytes().await.map(|b| b.to_vec()).map_err(|e| e.to_string())
    }

    pub async fn get_file(&self, key: &str, path: &Path) -> R<u64> {
        let mut r = self.send(reqwest::Method::GET, key, &[], vec![], &[]).await?;
        if !r.status().is_success() {
            return Err(format!("S3 {key}: HTTP {}", r.status().as_u16()));
        }
        let mut f = tokio::fs::File::create(path).await.map_err(|e| format!("{}: {e}", path.display()))?;
        let mut n = 0u64;
        while let Some(chunk) = r.chunk().await.map_err(|e| format!("S3 {key}: {e}"))? {
            f.write_all(&chunk).await.map_err(|e| e.to_string())?;
            n += chunk.len() as u64;
        }
        f.flush().await.map_err(|e| e.to_string())?;
        Ok(n)
    }

    pub async fn delete(&self, key: &str) -> R<()> {
        let r = self.send(reqwest::Method::DELETE, key, &[], vec![], &[]).await?;
        let status = r.status();
        if !status.is_success() && status.as_u16() != 404 {
            return Err(format!("S3 delete {key}: HTTP {}", status.as_u16()));
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn create_bucket(&self) -> R<()> {
        let r = self.send(reqwest::Method::PUT, "", &[], vec![], &[]).await?;
        let st = r.status().as_u16();
        let t = r.text().await.unwrap_or_default();
        if st == 200 || t.contains("BucketAlreadyOwnedByYou") || t.contains("BucketAlreadyExists") {
            Ok(())
        } else {
            Err(format!("create bucket: HTTP {st} {t}"))
        }
    }

    /// Every (key, size) under a prefix.
    pub async fn list(&self, prefix: &str) -> R<Vec<(String, u64)>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..1000 {
            let mut q = vec![("list-type".to_string(), "2".to_string()), ("prefix".to_string(), prefix.to_string())];
            if let Some(t) = &token {
                q.push(("continuation-token".to_string(), t.clone()));
            }
            let r = self.send(reqwest::Method::GET, "", &q, vec![], &[]).await?;
            let text = Self::expect_ok(r, "list").await?;
            out.extend(parse_list(&text));
            let truncated = xml_values(&text, "IsTruncated").first().map(|s| s == "true").unwrap_or(false);
            token = xml_values(&text, "NextContinuationToken").into_iter().next();
            if !truncated || token.is_none() {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS SigV4 test suite, "get-vanilla".
    #[test]
    fn sigv4_get_vanilla() {
        let headers = vec![("host".to_string(), "example.amazonaws.com".to_string()), ("x-amz-date".to_string(), "20150830T123600Z".to_string())];
        let a = authorization(
            &ToSign { method: "GET", path: "/", query: &[], headers: &headers, payload_sha: EMPTY_SHA, amz_date: "20150830T123600Z", region: "us-east-1", service: "service" },
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        );
        assert_eq!(
            a,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    /// The S3 documentation example "GET Object" (Range header, examplebucket/test.txt).
    #[test]
    fn sigv4_s3_get_object() {
        let headers = vec![
            ("host".to_string(), "examplebucket.s3.amazonaws.com".to_string()),
            ("range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), EMPTY_SHA.to_string()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let a = authorization(
            &ToSign { method: "GET", path: "/test.txt", query: &[], headers: &headers, payload_sha: EMPTY_SHA, amz_date: "20130524T000000Z", region: "us-east-1", service: "s3" },
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert!(a.ends_with("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), "{a}");
        assert!(a.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
    }

    /// The S3 documentation example "GET Bucket Lifecycle" (query without value) and ListObjects.
    #[test]
    fn sigv4_s3_query() {
        let headers = vec![
            ("host".to_string(), "examplebucket.s3.amazonaws.com".to_string()),
            ("x-amz-content-sha256".to_string(), EMPTY_SHA.to_string()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let q = vec![("lifecycle".to_string(), String::new())];
        let a = authorization(
            &ToSign { method: "GET", path: "/", query: &q, headers: &headers, payload_sha: EMPTY_SHA, amz_date: "20130524T000000Z", region: "us-east-1", service: "s3" },
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert!(a.ends_with("Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"), "{a}");
        let q = vec![("max-keys".to_string(), "2".to_string()), ("prefix".to_string(), "J".to_string())];
        let a = authorization(
            &ToSign { method: "GET", path: "/", query: &q, headers: &headers, payload_sha: EMPTY_SHA, amz_date: "20130524T000000Z", region: "us-east-1", service: "s3" },
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        assert!(a.ends_with("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"), "{a}");
    }

    #[test]
    fn encoding_and_xml() {
        assert_eq!(uri_encode("a b/c+d~", true), "a%20b/c%2Bd~");
        assert_eq!(uri_encode("a/b", false), "a%2Fb");
        let xml = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>p/h/20261205-020000/index.json</Key><Size>120</Size></Contents><Contents><Key>a&amp;b</Key><Size>5</Size></Contents></ListBucketResult>";
        assert_eq!(parse_list(xml), vec![("p/h/20261205-020000/index.json".to_string(), 120), ("a&b".to_string(), 5)]);
        assert_eq!(xml_values("<InitiateMultipartUploadResult><UploadId>abc</UploadId></InitiateMultipartUploadResult>", "UploadId"), vec!["abc"]);
    }
}
