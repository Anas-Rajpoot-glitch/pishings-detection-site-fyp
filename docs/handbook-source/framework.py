from pathlib import Path
from xml.sax.saxutils import escape
import json, math
from reportlab.lib.pagesizes import A4
from reportlab.lib.colors import HexColor as C
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.utils import ImageReader

D=Path(__file__).resolve().parent
ROOT=D.parents[1]
OUT=ROOT/'docs'/'LinkSentry - System and Model Handbook.pdf'
for fam,path in [('Text','calibri'),('Heavy','calibrib'),('Display','georgia'),('Code','consola')]:
    pdfmetrics.registerFont(TTFont(fam,'C:/Windows/Fonts/'+path+'.ttf'))
pdfmetrics.registerFontFamily('Text',normal='Text',bold='Heavy',italic='Text',boldItalic='Heavy')
c=Canvas(str(OUT),pagesize=A4)
c.setTitle("LinkSentry | System and model handbook")
c.setAuthor("LinkSentry")
c.setSubject("Installation, architecture, detection models, experiments and operations")
W,H=A4;L=44;A=W-2*L
dark='#10232c';teal='#007566';mint='#aceed0';muted='#49606a';pale='#e9f3f0'
number=0
def fill(x,y,w,h,co):
    c.setFillColor(C(co));c.rect(x,y,w,h,fill=1,stroke=0)
def tx(x,y,s,f='Text',sz=11,co=dark):
    c.setFont(f,sz);c.setFillColor(C(co));c.drawString(x,y,s)
def para(x,top,w,s,sz=12,lead=16,co=dark,f='Text',draw=True):
    el=Paragraph(s,ParagraphStyle('body',fontName=f,fontSize=sz,leading=lead,textColor=C(co)))
    _,h=el.wrap(w,9000)
    if draw:el.drawOn(c,x,top-h)
    return h
def p(s):
    global y
    y-=para(L,y,A,s)+10
def title(s):
    global y
    y-=3;tx(L,y-14,s,'Heavy',15,teal);y-=23
def start(section,name,lead):
    global y,number
    number+=1; c.bookmarkPage('p'+str(number));c.addOutlineEntry(name,'p'+str(number))
    fill(0,H-6,W,6,'#37ad91')
    tx(L,H-35,'LINKSENTRY','Heavy',10,teal);tx(W-153,H-35,'TECHNICAL HANDBOOK','Heavy',9,muted)
    tx(L,H-76,section.upper(),'Heavy',10,teal);size=26
    while pdfmetrics.stringWidth(name,'Display',size)>A:size-=.5
    tx(L,H-114,name,'Display',size)
    y=H-130;y-=para(L,y,A,lead,13.2,17.5,muted)+18
def table(headers,rows,weights):
    global y
    widths=[A*w for w in weights]
    for i,row in enumerate([headers]+rows):
        opts=(10.8,14.1,'#ffffff' if i==0 else dark,'Heavy' if i==0 else 'Text')
        heights=[para(0,0,w-15,str(s),*opts,draw=False) for w,s in zip(widths,row)]
        rh=max(heights)+14
        fill(L,y-rh,A,rh,teal if i==0 else ('#eef5f2' if i%2 else '#f8faf9'))
        x=L
        for w,s in zip(widths,row):
            para(x+7,y-6,w-15,str(s),*opts);x+=w
        y-=rh
    y-=14
def code(s):
    global y
    lines=s.splitlines();h=15+13*len(lines);fill(L,y-h,A,h,'#e9eff2')
    for i,line in enumerate(lines):
        assert pdfmetrics.stringWidth(line,'Code',9.8)<A-18, line
        tx(L+9,y-15-13*i,line,'Code',9.8)
    y-=h+12
def end(tip):
    global y
    h=para(0,0,A-20,tip,10.8,14,draw=False)+20
    assert y>66+h,(number,y,66+h)
    fill(L,60,A,h,pale)
    para(L+10,60+h-9,A-20,tip,10.8,14)
    tx(L,28,'LINKSENTRY   /   SYSTEM AND MODEL HANDBOOK','Heavy',8,muted)
    tx(W-L-15,27,f'{number:02d}','Heavy',10,teal)
    c.showPage()
def link(label,url):return '<link href="'+url+'" color="#007566"><u>'+label+'</u></link>'
def meta(rel):return json.loads((ROOT/rel).read_text(encoding='utf-8-sig'))
def percent(v):return f'{v:.2%}'
def cover():
    global number
    number=1;c.bookmarkPage('p1');c.addOutlineEntry('LinkSentry handbook','p1');fill(0,0,W,H,dark)
    fill(0,H-9,W,9,'#41cfa6');tx(L,H-70,'LINKSENTRY','Heavy',17,mint)
    tx(L,H-137,'System and','Display',39,'#ffffff');tx(L,H-184,'model handbook','Display',39,'#ffffff')
    para(L,H-210,A,'Build, run and evaluate a website phishing detector that explains the evidence behind a warning.',16,21,'#cde1e3')
    shot=ROOT/'docs'/'scanner-dark.png'
    if shot.is_file():
        image=ImageReader(str(shot));w,h=image.getSize();scale=min(A/w,365/h)
        c.drawImage(image,L+(A-w*scale)/2,168+(365-h*scale)/2,w*scale,h*scale,mask='auto')
    tx(L,111,'IMPLEMENTATION   /   TRAINING   /   VALIDATION   /   OPERATIONS','Heavy',9,mint)
    tx(L,82,'Web checker, browser extension and model release service','Text',12,'#d7e4e4')
    c.showPage()
