use std::hint::black_box;
use std::time::Duration;

#[inline(never)]
fn checksum_mix(mut state: u64, rounds: u32) -> u64 {
    for i in 0..rounds {
        let salt = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        state ^= salt;
        state = state.rotate_left(13);
        state = state.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        state ^= state >> 27;
    }
    black_box(state)
}

#[inline(never)]
fn insertion_sort_step(buf: &mut [i32]) -> i64 {
    for i in 1..buf.len() {
        let key = buf[i];
        let mut j = i;
        while j > 0 && buf[j - 1] > key {
            buf[j] = buf[j - 1];
            j -= 1;
        }
        buf[j] = key;
    }
    let mut sum = 0i64;
    for &x in buf.iter() {
        sum = sum.wrapping_add(x as i64);
    }
    black_box(sum)
}

#[inline(never)]
fn prime_count_range(limit: u32) -> u32 {
    let mut count = 0u32;
    let mut n = 2u32;
    while n <= limit {
        let mut is_prime = true;
        let mut d = 2u32;
        while d.saturating_mul(d) <= n {
            if n % d == 0 {
                is_prime = false;
                break;
            }
            d += 1;
        }
        if is_prime {
            count += 1;
        }
        n += 1;
    }
    black_box(count)
}

#[inline(never)]
fn vector_dot_f64(a: &[f64; 8], b: &[f64; 8]) -> f64 {
    let mut acc = 0.0f64;
    for i in 0..8 {
        acc += a[i] * b[i];
    }
    black_box(acc)
}

pub fn run() -> ! {
    let mut hash = 0x1234_5678_9ABC_DEF0u64;
    let mut arr = [42i32, 7, -3, 99, 15, 0, 64, 18, -11, 5, 33, 21];
    let mut va = [1.25f64, 2.5, 3.75, 4.125, 5.5, 6.25, 7.75, 8.5];
    let vb = [0.5f64, 1.5, -0.25, 2.0, 0.75, -1.0, 1.25, 0.25];
    let mut iter = 0u64;

    loop {
        hash = checksum_mix(hash, 128);
        for (idx, slot) in arr.iter_mut().enumerate() {
            *slot = ((*slot)
                .wrapping_mul(17)
                .wrapping_add((hash as i32) ^ (idx as i32)))
                % 500;
        }
        let sorted_sum = insertion_sort_step(&mut arr);
        let primes = prime_count_range(250);
        va[0] = ((hash & 0xFF) as f64) * 0.125;
        let dot = vector_dot_f64(&va, &vb);

        black_box((sorted_sum, primes, dot));
        iter = iter.wrapping_add(1);
        if (iter & 0x3) == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
