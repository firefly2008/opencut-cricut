//! Overzicht van een opname: per kanaal en richting het aantal berichten,
//! lengtes, entropie en veelvoorkomende beginbytes. Plus een spec-sjabloon
//! dat Team A in eigen woorden invult.

use std::collections::BTreeMap;

use super::{hex, Channel, Direction, Message};

#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub channel: Channel,
    pub dir: Direction,
    pub count: usize,
    pub bytes: usize,
    pub min_len: usize,
    pub max_len: usize,
    /// Shannon-entropie over alle bytes, in bits per byte (0..=8).
    pub entropy: f64,
    /// Aandeel leesbare ASCII (0x20..0x7e, \r, \n, \t).
    pub ascii: f64,
    /// Meest voorkomende eerste 2 bytes, met aantal.
    pub top_prefixes: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Grotendeels leesbare tekst (bv. HPGL of G-code).
    Text,
    /// Hoge entropie: waarschijnlijk versleuteld of gecomprimeerd.
    LooksEncrypted,
    /// Gestructureerd binair (lage tot middelmatige entropie).
    Binary,
    /// Te weinig data om iets te zeggen.
    TooLittle,
}

impl Verdict {
    pub fn nl(self) -> &'static str {
        match self {
            Verdict::Text => "leesbare tekst",
            Verdict::LooksEncrypted => "lijkt versleuteld of gecomprimeerd",
            Verdict::Binary => "gestructureerd binair",
            Verdict::TooLittle => "te weinig data",
        }
    }
}

pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

impl Stream {
    pub fn verdict(&self) -> Verdict {
        // Entropie over weinig bytes is onbetrouwbaar (max log2(n)).
        if self.bytes < 256 {
            Verdict::TooLittle
        } else if self.ascii > 0.9 {
            Verdict::Text
        } else if self.entropy > 7.5 {
            Verdict::LooksEncrypted
        } else {
            Verdict::Binary
        }
    }
}

pub fn streams(msgs: &[Message]) -> Vec<Stream> {
    let mut groups: BTreeMap<(Channel, Direction), Vec<&Message>> = BTreeMap::new();
    for m in msgs {
        groups.entry((m.channel, m.dir)).or_default().push(m);
    }
    groups
        .into_iter()
        .map(|((channel, dir), ms)| {
            let all: Vec<u8> = ms.iter().flat_map(|m| m.data.iter().copied()).collect();
            let ascii = all
                .iter()
                .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
                .count() as f64
                / all.len().max(1) as f64;
            let mut pre: BTreeMap<String, usize> = BTreeMap::new();
            for m in &ms {
                *pre.entry(hex(&m.data[..m.data.len().min(2)])).or_default() += 1;
            }
            let mut top: Vec<_> = pre.into_iter().collect();
            top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            top.truncate(5);
            Stream {
                channel,
                dir,
                count: ms.len(),
                bytes: all.len(),
                min_len: ms.iter().map(|m| m.data.len()).min().unwrap_or(0),
                max_len: ms.iter().map(|m| m.data.len()).max().unwrap_or(0),
                entropy: entropy(&all),
                ascii,
                top_prefixes: top,
            }
        })
        .collect()
}

pub fn report(streams: &[Stream]) -> String {
    let mut s = String::from(
        "kanaal                     richting     berichten   bytes  lengte    entropie  ascii  oordeel\n",
    );
    for st in streams {
        s.push_str(&format!(
            "{:<26} {:<12} {:>9} {:>7}  {:>3}-{:<5} {:>5.2}  {:>5.0}%  {}\n",
            st.channel.to_string(),
            st.dir.to_string(),
            st.count,
            st.bytes,
            st.min_len,
            st.max_len,
            st.entropy,
            st.ascii * 100.0,
            st.verdict().nl()
        ));
    }
    s
}

/// Markdown-sjabloon. Feiten (tabel) worden ingevuld; de beschrijving
/// schrijft Team A zelf, zonder bytes uit Design Space of firmware over te nemen.
pub fn spec_template(source: &str, streams: &[Stream]) -> String {
    let mut s = format!(
        "# Protocolspecificatie (concept, Team A)\n\n\
         Bron: eigen opname `{source}`. Opgenomen door: ____ op ____ (datum).\n\
         Machine: ____ (model, firmwareversie uit het machinemenu/app). Design Space-versie: ____.\n\
         Handeling tijdens de opname (bv. \"verbinden, één vierkant 20x20 mm snijden\"): ____\n\n\
         > Regels: beschrijf gedrag in eigen woorden. Neem geen sleutels, certificaten of\n\
         > code uit Design Space of firmware over. Ruwe opnames blijven lokaal en gaan\n\
         > niet naar Team B of naar git.\n\n\
         ## Kanalen\n\n\
         | kanaal | richting | berichten | bytes | lengte | entropie | oordeel |\n\
         |---|---|---|---|---|---|---|\n"
    );
    for st in streams {
        s.push_str(&format!(
            "| {} | {} | {} | {} | {}-{} | {:.2} | {} |\n",
            st.channel,
            st.dir,
            st.count,
            st.bytes,
            st.min_len,
            st.max_len,
            st.entropy,
            st.verdict().nl()
        ));
    }
    let encrypted = streams
        .iter()
        .any(|st| st.dir == Direction::HostToDevice && st.verdict() == Verdict::LooksEncrypted);
    s.push_str("\n## Conclusie versleuteling\n\n");
    s.push_str(if encrypted {
        "Minstens één kanaal pc->machine heeft entropie > 7,5 bit/byte: de opdrachten zijn \
         waarschijnlijk versleuteld. Dan stopt het clean-room-traject hier en gaat de vraag \
         terug naar de jurist (zie `docs/CLEAN-ROOM.md`).\n"
    } else {
        "Geen kanaal pc->machine lijkt versleuteld. Ga verder met de secties hieronder.\n"
    });
    s.push_str(
        "\n## Verbinden en handshake\n\n____\n\n\
         ## Berichtopbouw (velden, lengtes, volgorde)\n\n____\n\n\
         ## Snijopdracht (bewegen, mes omlaag/omhoog, druk, snelheid)\n\n____\n\n\
         ## Antwoorden en foutmeldingen van de machine\n\n____\n\n\
         ## Open vragen\n\n____\n",
    );
    s
}
