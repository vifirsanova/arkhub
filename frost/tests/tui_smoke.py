"""Run after `cargo build --bin tui`; requires pexpect and a Unix PTY."""
import pexpect
p=pexpect.spawn('target/debug/tui', encoding='utf-8', timeout=30, dimensions=(45,130))
p.expect('SETUP'); p.send('\r'); p.expect('KEYS'); p.send('\r'); p.expect('MESSAGE')
p.send('test\r'); p.expect('ROUND 1')
p.send(' '); p.send('\x1b[B'); p.send(' '); p.send('\x1b[B'); p.send(' '); p.send('\r')
p.expect('ROUND 2'); p.expect('not enough signature shares'); p.send('\r')
p.expect('AGGREGATE'); p.send('\r'); p.expect('VERIFY'); p.expect('VALID')
p.send('q'); p.expect(pexpect.EOF)
print('TUI passed: setup -> VALID; k-1 was rejected')
