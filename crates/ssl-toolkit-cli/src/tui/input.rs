//! A one-line text box

use super::draw::{BLUE, DIM, PAPER, b, s, width};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::Line;

#[derive(Debug, Clone, Default)]
pub struct Input {
    chars: Vec<char>,
    at: usize,
}

impl Input {
    pub fn new(text: &str) -> Self {
        let chars: Vec<char> = text.chars().filter(|c| !c.is_control()).collect();
        Self {
            at: chars.len(),
            chars,
        }
    }

    pub fn text(&self) -> String {
        self.chars.iter().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }

    pub fn at_end(&self) -> bool {
        self.at == self.chars.len()
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn insert(&mut self, text: &str) {
        for c in text.chars().filter(|c| !c.is_control()) {
            self.chars.insert(self.at, c);
            self.at += 1;
        }
    }

    /// Returns false if the key means nothing to a text box
    pub fn key(&mut self, k: KeyEvent) -> bool {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('u') if ctrl => {
                self.chars.drain(..self.at);
                self.at = 0;
            }
            KeyCode::Char('w') if ctrl => {
                let word = |c: char| c.is_alphanumeric();
                while self.at > 0 && !word(self.chars[self.at - 1]) {
                    self.at -= 1;
                    self.chars.remove(self.at);
                }
                while self.at > 0 && word(self.chars[self.at - 1]) {
                    self.at -= 1;
                    self.chars.remove(self.at);
                }
            }
            KeyCode::Char('a') if ctrl => self.at = 0,
            KeyCode::Char('e') if ctrl => self.at = self.chars.len(),
            KeyCode::Char(c) if !ctrl => self.insert(&c.to_string()),
            KeyCode::Backspace if self.at > 0 => {
                self.at -= 1;
                self.chars.remove(self.at);
            }
            KeyCode::Backspace => {}
            KeyCode::Delete if self.at < self.chars.len() => {
                self.chars.remove(self.at);
            }
            KeyCode::Left => self.at = self.at.saturating_sub(1),
            KeyCode::Right => self.at = (self.at + 1).min(self.chars.len()),
            KeyCode::Home => self.at = 0,
            KeyCode::End => self.at = self.chars.len(),
            _ => return false,
        }
        true
    }

    /// The text with a cursor. `ghost` is a suggested ending, or a hint when
    /// there is no text yet.
    pub fn line(&self, ghost: &str, focused: bool, room: usize) -> Line<'static> {
        if !focused {
            let text = self.text();
            return Line::from(if text.is_empty() {
                s(ghost, DIM)
            } else {
                s(text, PAPER)
            });
        }
        // Keep the cursor in view when the text is wider than the box.
        let mut first = 0;
        while width(&self.chars[first..self.at].iter().collect::<String>()) + 1 > room {
            first += 1;
        }
        let part = |c: &[char]| c.iter().collect::<String>();
        let mut spans = vec![
            b(part(&self.chars[first..self.at]), PAPER),
            s("▏", BLUE),
            b(part(&self.chars[self.at..]), PAPER),
        ];
        if self.at_end() {
            spans.push(s(ghost, DIM));
        }
        Line::from(spans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_in_the_middle_and_deletes_words() {
        let press = |i: &mut Input, code, m| i.key(KeyEvent::new(code, m));
        let mut i = Input::new("exmple.com");
        for _ in 0..8 {
            press(&mut i, KeyCode::Left, KeyModifiers::NONE);
        }
        press(&mut i, KeyCode::Char('a'), KeyModifiers::NONE);
        assert_eq!(i.text(), "example.com");
        press(&mut i, KeyCode::End, KeyModifiers::NONE);
        press(&mut i, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(i.text(), "example.");
        i.insert("org\n");
        assert_eq!(i.text(), "example.org");
        assert!(i.line("", true, 5).width() <= 6);
    }
}
