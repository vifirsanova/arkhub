use std::io;
use crossterm::{event::{self, Event, KeyCode, KeyEventKind}, execute, terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode}};
use ratatui::{prelude::*, widgets::{Block, Borders, List, ListItem, Paragraph, Wrap}};
use sss_demo::{EncodedShare, ReconstructRequest, SplitRequest};

struct TerminalGuard;
impl Drop for TerminalGuard { fn drop(&mut self) { let _ = disable_raw_mode(); let _ = execute!(io::stdout(), LeaveAlternateScreen); } }
struct App { secret:String, k:String, n:String, focus:usize, cursor:usize, threshold:u8, shares:Vec<EncodedShare>, selected:Vec<bool>, status:String }
impl App {
    fn new()->Self {Self{secret:"hello world".into(),k:"3".into(),n:"5".into(),focus:0,cursor:0,threshold:0,shares:Vec::new(),selected:Vec::new(),status:"Tab: switch field  •  F5: split  •  F6: reconstruct  •  Esc: quit".into()}}
    fn split(&mut self) {
        let parsed=self.k.parse::<u8>().ok().zip(self.n.parse::<u8>().ok());
        let Some((k,n))=parsed else {self.status="k and n must be integers from 2 to 255".into();return};
        match sss_demo::split(SplitRequest{secret:self.secret.clone(),k,n}) {Ok(r)=>{self.shares=r.shares;self.threshold=k;self.selected=(0..self.shares.len()).map(|i|i<k as usize).collect();self.cursor=0;self.status=format!("Created {n} shares. Select exactly {k} and press F6.");},Err(e)=>self.status=e}
    }
    fn reconstruct(&mut self) {
        let shares=self.shares.iter().zip(&self.selected).filter(|(_,s)|**s).map(|(s,_)|EncodedShare{index:s.index,data:s.data.clone()}).collect();
        match sss_demo::reconstruct(ReconstructRequest{k:self.threshold,shares}) {Ok(r)=>self.status=format!("Recovered: {}  |  hex: {}",r.text.unwrap_or_else(||"(not UTF-8)".into()),r.secret_hex),Err(e)=>self.status=format!("Reconstruction: {e}")}
    }
    fn key(&mut self, code:KeyCode)->bool {
        match code {
            KeyCode::Esc=>return false,
            KeyCode::Tab=>self.focus=(self.focus+1)%4,
            KeyCode::BackTab=>self.focus=(self.focus+3)%4,
            KeyCode::F(5)=>self.split(), KeyCode::F(6)=>self.reconstruct(),
            KeyCode::Up if self.focus==3 => self.cursor=self.cursor.saturating_sub(1),
            KeyCode::Down if self.focus==3 && self.cursor+1<self.shares.len()=>self.cursor+=1,
            KeyCode::Char(' ') if self.focus==3 => {if let Some(v)=self.selected.get_mut(self.cursor){*v=!*v;}},
            KeyCode::Backspace if self.focus<3 => {match self.focus {0=>&mut self.secret,1=>&mut self.k,_=>&mut self.n}.pop();},
            KeyCode::Char(c) if self.focus<3 => {let target=match self.focus {0=>&mut self.secret,1=>&mut self.k,_=>&mut self.n}; if (self.focus==0 && target.len()+c.len_utf8()<=1024) || (self.focus!=0 && c.is_ascii_digit() && target.len()<3) {target.push(c);}},
            _=>{}
        } true
    }
}
fn draw(frame:&mut Frame,app:&App) {
    let areas=Layout::vertical([Constraint::Length(3),Constraint::Length(3),Constraint::Length(3),Constraint::Length(3),Constraint::Min(4),Constraint::Length(4)]).split(frame.area());
    frame.render_widget(Paragraph::new("EDUCATIONAL DEMO ONLY — use disposable secrets; values are shown in memory and on screen.").wrap(Wrap{trim:true}).block(Block::default().borders(Borders::ALL).title(" Shamir Secret Sharing ")),areas[0]);
    for (i,(label,value)) in [("Secret (UTF-8)",app.secret.as_str()),("Threshold k",app.k.as_str()),("Total shares n",app.n.as_str())].iter().enumerate() {
        let style=if app.focus==i {Style::default().fg(Color::Cyan)}else{Style::default()};
        frame.render_widget(Paragraph::new(*value).block(Block::default().borders(Borders::ALL).border_style(style).title(format!(" {label} "))),areas[i+1]);
    }
    let rows:Vec<ListItem>=app.shares.iter().zip(&app.selected).enumerate().map(|(i,(s,checked))|{let line=format!("{} [{}] #{}: {}",if app.focus==3 && app.cursor==i {">"}else{" "},if *checked {"x"}else{" "},s.index,s.data);ListItem::new(line)}).collect();
    let chosen=app.selected.iter().filter(|x|**x).count();
    let style=if app.focus==3 {Style::default().fg(Color::Cyan)}else{Style::default()};
    let mut state=ratatui::widgets::ListState::default(); if !app.shares.is_empty(){state.select(Some(app.cursor));}
    frame.render_stateful_widget(List::new(rows).block(Block::default().borders(Borders::ALL).border_style(style).title(format!(" Shares — {chosen} selected; arrows + space "))),areas[4],&mut state);
    frame.render_widget(Paragraph::new(app.status.as_str()).wrap(Wrap{trim:true}).block(Block::default().borders(Borders::ALL).title(" Tab: focus | F5: split | F6: reconstruct | Esc: exit ")),areas[5]);
}
fn main()->io::Result<()> {
    enable_raw_mode()?; let guard=TerminalGuard;
    execute!(io::stdout(),EnterAlternateScreen)?;
    let mut terminal=Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut app=App::new();
    loop {terminal.draw(|f|draw(f,&app))?; if let Event::Key(key)=event::read()? {if key.kind==KeyEventKind::Press && !app.key(key.code){break}}}
    drop(guard); Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_select_and_reconstruct() {
        let mut a=App::new();
        a.key(KeyCode::F(5));
        assert_eq!(a.shares.len(),5);
        a.key(KeyCode::F(6));
        assert!(a.status.contains("Recovered: hello world"));
        a.focus=3;
        a.key(KeyCode::Char(' '));
        a.key(KeyCode::F(6));
        assert!(a.status.contains("insufficient"));
    }
    #[test]
    fn keyboard_focus_and_exit() {
        let mut a=App::new();
        assert!(a.key(KeyCode::Tab));
        assert_eq!(a.focus,1);
        a.key(KeyCode::Backspace);
        a.key(KeyCode::Char('2'));
        assert_eq!(a.k,"2");
        assert!(!a.key(KeyCode::Esc));
    }
}
