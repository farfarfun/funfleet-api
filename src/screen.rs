use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Run {
    pub text: String,
    fg: Option<u32>,
    bg: Option<u32>,
    bold: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    italic: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    underline: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    strike: bool,
}

impl Run {
    pub fn valid(&self) -> bool {
        !self.text.is_empty()
            && [self.fg, self.bg]
                .into_iter()
                .flatten()
                .all(|rgb| rgb <= 0xffffff)
            && !self
                .text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    }
}

#[cfg(unix)]
fn color(n: u8) -> u32 {
    match n {
        0..=15 => [
            0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0,
            0x808080, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
        ][n as usize],
        16..=231 => {
            let n = (n - 16) as usize;
            let levels = [0, 95, 135, 175, 215, 255];
            (levels[n / 36] << 16) | (levels[n / 6 % 6] << 8) | levels[n % 6]
        }
        _ => (8 + 10 * u32::from(n - 232)) * 0x010101,
    }
}

#[cfg(unix)]
pub(super) fn parse(body: &str) -> Result<Vec<Run>, Error> {
    let invalid = "unsupported terminal control sequence";
    let mut runs = Vec::new();
    let (mut fg, mut bg, mut bold) = (None, None, false);
    let (mut italic, mut underline, mut strike, mut inverse) = (false, false, false, false);
    for (i, part) in body.split('\x1b').enumerate() {
        let mut text = part;
        if i > 0 {
            let (params, rest) = part
                .strip_prefix('[')
                .and_then(|p| p.split_once('m'))
                .ok_or(invalid)?;
            if params.len() > 128 {
                return Err(invalid.into());
            }
            let mut codes = params
                .split(';')
                .map(|v| if v.is_empty() { Ok(0u8) } else { v.parse() });
            while let Some(code) = codes.next() {
                match code? {
                    0 => {
                        (fg, bg, bold) = (None, None, false);
                        (italic, underline, strike, inverse) = (false, false, false, false);
                    }
                    3 => italic = true,
                    23 => italic = false,
                    4 => underline = true,
                    24 => underline = false,
                    7 => inverse = true,
                    27 => inverse = false,
                    8 => return Err("concealed terminal text cannot be shared".into()),
                    9 => strike = true,
                    29 => strike = false,
                    1 => bold = true,
                    22 => bold = false,
                    39 => fg = None,
                    49 => bg = None,
                    n @ (30..=37 | 90..=97) => {
                        fg = Some(color(if n < 90 { n - 30 } else { n - 90 + 8 }))
                    }
                    n @ (40..=47 | 100..=107) => {
                        bg = Some(color(if n < 100 { n - 40 } else { n - 100 + 8 }))
                    }
                    n @ (38 | 48) => {
                        let mut next = || codes.next().ok_or(invalid)?.map_err(|_| invalid);
                        let rgb = match next()? {
                            5 => color(next()?),
                            2 => u32::from_be_bytes([0, next()?, next()?, next()?]),
                            _ => return Err(invalid.into()),
                        };
                        if n == 38 {
                            fg = Some(rgb)
                        } else {
                            bg = Some(rgb)
                        }
                    }
                    _ => (),
                }
            }
            text = rest;
        }
        if !text.is_empty() {
            let run = Run {
                text: text.to_owned(),
                fg: if inverse { bg.or(Some(0)) } else { fg },
                bg: if inverse { fg.or(Some(0xffffff)) } else { bg },
                bold,
                italic,
                underline,
                strike,
            };
            if !run.valid() || runs.len() >= 1024 {
                return Err(invalid.into());
            }
            runs.push(run);
        }
    }
    Ok(runs)
}

#[cfg(all(test, unix))]
#[test]
fn only_sgr_and_visible_text() {
    let runs = parse("前\x1b[1;38;5;196;48;2;1;2;3m红\x1b[m尾").unwrap();
    assert_eq!(runs.len(), 3);
    assert!(runs[1].bold && runs[1].fg == Some(0xff0000) && runs[1].bg == Some(0x010203));
    assert!(!runs[2].bold && runs[2].fg.is_none() && runs[2].bg.is_none());
    let styled = parse("\x1b[3;4;7;9;31mA\x1b[23;24;27;29mB").unwrap();
    assert!(
        styled[0].italic
            && styled[0].underline
            && styled[0].strike
            && styled[0].bg == Some(color(1))
    );
    assert!(
        !styled[1].italic
            && !styled[1].underline
            && !styled[1].strike
            && styled[1].fg == Some(color(1))
    );
    for bad in [
        "\x1b[8msecret",
        "\x1b]52;c;secret\x07",
        "\x1b[38;2;1m",
        "\x1b[2J",
        "\x00",
    ] {
        assert!(parse(bad).is_err());
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Input {
    Text(String),
    Key(String),
    Resize([u16; 2]),
}

impl Input {
    pub fn valid(&self) -> bool {
        match self {
            Self::Text(text) => {
                !text.is_empty() && text.len() <= 1024 && !text.chars().any(char::is_control)
            }
            Self::Resize([cols, rows]) => (40..=240).contains(cols) && (8..=80).contains(rows),
            Self::Key(key) => matches!(
                key.as_str(),
                "Enter"
                    | "Escape"
                    | "Tab"
                    | "BSpace"
                    | "Up"
                    | "Down"
                    | "Left"
                    | "Right"
                    | "C-c"
                    | "Disconnect"
            ),
        }
    }
}
