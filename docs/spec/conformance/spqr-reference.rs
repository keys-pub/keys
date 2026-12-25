// Optional reference probe for the public test roots. See README for isolated build steps.
// Intentionally independent of the Keys crate and its dependency graph.
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};
use spqr::{ChainParams, Direction, Params, Version};

fn main() {
    let v: Value = serde_json::from_reader(std::io::stdin()).unwrap();
    let roots = STANDARD
        .decode(v["sessionRoots"].as_str().unwrap())
        .unwrap();
    let init = |direction| {
        spqr::initial_state(Params {
            direction,
            version: Version::V1,
            min_version: Version::V1,
            auth_key: &roots[32..],
            chain_params: ChainParams {
                max_jump: 1,
                max_ooo_keys: 1,
            },
        })
        .unwrap()
    };
    let mut a = init(Direction::A2B);
    let mut b = init(Direction::B2A);
    let mut rng = StdRng::from_seed([30; 32]);
    let mut first = vec![];
    let mut sizes = vec![];
    for i in 0..128 {
        // The invitee sends acceptance first. Exercise bursts and direction changes.
        let (tx, rx) = if i % 4 == 0 || i % 4 == 3 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let send = spqr::send(tx, &mut rng).unwrap();
        assert_eq!(send.msg[0], 1);
        assert!((1..=2048).contains(&send.msg.len()));
        let recv = spqr::recv(rx, &send.msg).unwrap();
        assert_eq!(send.key, recv.key);
        let key = send.key.unwrap();
        assert_eq!(key.len(), 32);
        sizes.push(send.msg.len());
        if i < 3 {
            first.push(json!({"wire": STANDARD.encode(&send.msg),"key": STANDARD.encode(&key)}));
        }
        *tx = send.state;
        *rx = recv.state;
    }
    eprintln!(
        "{} matching keys, SPQR bytes {}..{}",
        sizes.len(),
        sizes.iter().min().unwrap(),
        sizes.iter().max().unwrap()
    );
    println!("{}", serde_json::to_string_pretty(&first).unwrap());
}
