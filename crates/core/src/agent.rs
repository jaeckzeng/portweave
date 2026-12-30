//! One private agent per authenticated ssh.exe process. No general-purpose signing.
use signature::{Signer, Verifier};
use ssh_key::{private::Ed25519Keypair, PublicKey, Signature};

pub const MAX_FRAME: usize = 64 * 1024;
const BIND: &[u8] = b"session-bind@openssh.com";
const BOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn number(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn field(&mut self) -> Option<&'a [u8]> {
        let len = self.number()?;
        self.take(len as usize)
    }
    fn expect(&mut self, bytes: &[u8]) -> Option<()> {
        (self.field()? == bytes).then_some(())
    }
}

pub struct Agent {
    key: Ed25519Keypair,
    public: Vec<u8>,
    host: PublicKey,
    host_blob: Vec<u8>,
    user: String,
    session: Option<Vec<u8>>,
    signed: bool,
}
impl Agent {
    pub fn new(key: Ed25519Keypair, host: PublicKey, user: String) -> ssh_key::Result<Self> {
        let public = PublicKey::from(key.public).to_bytes()?;
        let host_blob = host.to_bytes()?;
        Ok(Self {
            key,
            public,
            host,
            host_blob,
            user,
            session: None,
            signed: false,
        })
    }
    /// Payload only. Transport independently enforces peer PID and frame bounds.
    pub fn reply(&mut self, payload: &[u8]) -> Vec<u8> {
        self.process(payload).unwrap_or_else(|| vec![5])
    }
    fn process(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() > MAX_FRAME || self.signed {
            return None;
        }
        let (&op, body) = payload.split_first()?;
        let mut req = Cursor(body);
        match op {
            27 if self.session.is_none() => {
                req.expect(BIND)?;
                req.expect(&self.host_blob)?;
                let session = req.field()?;
                if !(16..=64).contains(&session.len()) {
                    return None;
                }
                let proof = req.field()?;
                if req.0 != [0] {
                    return None;
                }
                let signature = Signature::try_from(proof).ok()?;
                if Vec::<u8>::try_from(signature.clone()).ok()? != proof {
                    return None;
                }
                Verifier::verify(&self.host, session, &signature).ok()?;
                self.session = Some(session.to_vec());
                Some(vec![6])
            }
            11 if self.session.is_some() && body.is_empty() => {
                let mut answer = vec![12, 0, 0, 0, 1];
                field(&mut answer, &self.public);
                field(&mut answer, b"PortWeave");
                Some(answer)
            }
            13 => {
                req.expect(&self.public)?;
                let data = req.field()?;
                if req.number()? != 0 || !req.0.is_empty() {
                    return None;
                }
                let mut auth = Cursor(data);
                auth.expect(self.session.as_ref()?)?;
                if auth.take(1)? != [50] {
                    return None;
                }
                auth.expect(self.user.as_bytes())?;
                auth.expect(b"ssh-connection")?;
                let method = auth.field()?;
                if (method != BOUND && method != b"publickey") || auth.take(1)? != [1] {
                    return None;
                }
                auth.expect(b"ssh-ed25519")?;
                auth.expect(&self.public)?;
                if method == BOUND {
                    auth.expect(&self.host_blob)?
                }
                if !auth.0.is_empty() {
                    return None;
                }
                let sig: Signature = self.key.try_sign(data).ok()?;
                let mut answer = vec![14];
                field(&mut answer, &Vec::<u8>::try_from(sig).ok()?);
                self.signed = true;
                Some(answer)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Agent, Vec<u8>) {
        let host = Ed25519Keypair::from_seed(&[8; 32]);
        let key = Ed25519Keypair::from_seed(&[9; 32]);
        let mut bind = vec![27];
        let agent = Agent::new(key, PublicKey::from(host.public), "demo".into()).unwrap();
        field(&mut bind, BIND);
        field(&mut bind, &agent.host_blob);
        field(&mut bind, &[4; 32]);
        let sig: Signature = host.try_sign(&[4; 32]).unwrap();
        field(&mut bind, &Vec::<u8>::try_from(sig).unwrap());
        bind.push(0);
        (agent, bind)
    }
    fn request(agent: &Agent, user: &[u8], method: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![];
        field(&mut data, &[4; 32]);
        data.push(50);
        field(&mut data, user);
        field(&mut data, b"ssh-connection");
        field(&mut data, method);
        data.push(1);
        field(&mut data, b"ssh-ed25519");
        field(&mut data, &agent.public);
        if method == BOUND {
            field(&mut data, &agent.host_blob)
        }
        let mut req = vec![13];
        field(&mut req, &agent.public);
        field(&mut req, &data);
        req.extend([0; 4]);
        (req, data)
    }
    #[test]
    fn one_authenticated_signature() {
        for method in [BOUND, b"publickey"] {
            let (mut a, bind) = fixture();
            assert_eq!(a.reply(&[11]), [5]);
            assert_eq!(a.reply(&bind), [6]);
            assert_eq!(a.reply(&bind), [5]);
            assert_eq!(a.reply(&[11])[0], 12);
            let (bad, _) = request(&a, b"other", method);
            assert_eq!(a.reply(&bad), [5]);
            let (req, data) = request(&a, b"demo", method);
            let mut wrong_session = req.clone();
            wrong_session[13 + a.public.len()] ^= 1;
            assert_eq!(a.reply(&wrong_session), [5]);
            let result = a.reply(&req);
            assert_eq!(result[0], 14);
            let signature = Signature::try_from(Cursor(&result[1..]).field().unwrap()).unwrap();
            Verifier::verify(&PublicKey::from(a.key.public), &data, &signature).unwrap();
            assert_eq!(a.reply(&req), [5]);
        }
    }
    #[test]
    fn fail_closed() {
        let (mut a, mut bind) = fixture();
        for len in 0..bind.len() {
            assert_eq!(a.reply(&bind[..len]), [5]);
        }
        *bind.last_mut().unwrap() = 1;
        assert_eq!(a.reply(&bind), [5]);
        bind.pop();
        *bind.last_mut().unwrap() ^= 1;
        bind.push(0);
        assert_eq!(a.reply(&bind), [5]);
        assert_eq!(a.reply(&[11]), [5]);
        assert_eq!(a.reply(&[13, 255, 255, 255, 255]), [5]);
    }
}
