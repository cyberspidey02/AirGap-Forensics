"""Visual styling only. No cryptographic or protocol dependencies."""
import math
from pathlib import Path
import tkinter as tk
from tkinter import ttk

BG='#09090d'; PANEL='#141419'; FIELD='#202027'; RED='#ef233c'; LINE='#73303b'; FG='#f2f2f2'; MUTED='#b6b6c2'; GREEN='#65e69a'

def apply_theme(root):
    root.configure(bg=BG)
    # Retain the PhotoImage for the life of the window.
    root._agf_window_icon = tk.PhotoImage(master=root, file=str(Path(__file__).with_name('assets') / 'spider_app_icon.png'))
    root.iconphoto(True, root._agf_window_icon)
    style=ttk.Style(root); style.theme_use('clam')
    style.configure('.',background=PANEL,foreground=FG,fieldbackground=FIELD,font=('Segoe UI',10),bordercolor=LINE,lightcolor=PANEL,darkcolor=PANEL,troughcolor=BG,arrowcolor=FG)
    style.configure('Workspace.TFrame',background=BG)
    style.configure('TButton',padding=(9,6),background=FIELD,foreground=FG,relief='raised',borderwidth=1)
    style.configure('Vertical.TScrollbar',background='#35222a',troughcolor=BG,bordercolor=BG,arrowcolor=MUTED,lightcolor='#35222a',darkcolor='#35222a')
    style.map('TButton',background=[('disabled',PANEL),('pressed','#731524'),('active','#3a232b')],foreground=[('disabled','#85858e'),('!disabled',FG)])
    style.configure('Primary.TButton',background='#b91630',foreground='white',font=('Segoe UI',10,'bold'),padding=(9,8))
    style.map('Primary.TButton',background=[('disabled',PANEL),('pressed','#741326'),('active','#df203a')])
    style.configure('TEntry',insertcolor=FG,fieldbackground=FIELD)
    style.configure('TCombobox',foreground=FG,fieldbackground=FIELD,selectbackground=FIELD,selectforeground=FG)
    style.map('TCombobox',fieldbackground=[('readonly',FIELD)],foreground=[('readonly',FG)],selectbackground=[('readonly',FIELD)],selectforeground=[('readonly',FG)])
    style.configure('Title.TLabel',font=('Segoe UI',22,'bold'),foreground=RED,background=BG)
    style.configure('Muted.TLabel',foreground=MUTED)
    style.configure('Section.TLabel',foreground='#ff6476',font=('Segoe UI',11,'bold'))
    style.configure('Success.TLabel',foreground=GREEN,font=('Segoe UI',11,'bold'))
    style.configure('Treeview',background=FIELD,fieldbackground=FIELD,foreground=FG,rowheight=29)
    style.configure('Treeview.Heading',background=PANEL,foreground=FG,font=('Segoe UI',10,'bold'))
    style.map('Treeview',background=[('selected','#8c2033')],foreground=[('selected','white')])
    style.configure('Horizontal.TProgressbar',background=RED,troughcolor=FIELD,bordercolor=PANEL)
    root.option_add('*TCombobox*Listbox.background',FIELD); root.option_add('*TCombobox*Listbox.foreground',FG)
    root.option_add('*TCombobox*Listbox.selectBackground','#8c2033')
    return style

def web(canvas,x,y,r,flip=1):
    angles=[math.pi*i/8 for i in range(5)]
    for a in angles:
        canvas.create_line(x,y,x+flip*r*math.cos(a),y+r*math.sin(a),fill='#4b1d28',width=1)
    for radius in (r*.22,r*.42,r*.65,r*.88):
        pts=[]
        for a in angles:pts.extend((x+flip*radius*math.cos(a),y+radius*math.sin(a)))
        canvas.create_line(*pts,fill='#4b1d28',smooth=True)

def brand(root,subtitle):
    header=tk.Canvas(root,height=77,bg=BG,highlightthickness=0)
    header._agf_emblem = tk.PhotoImage(master=header, file=str(Path(__file__).with_name('assets') / 'spider_header.png'))
    def draw(event=None):
        header.delete('all'); w=header.winfo_width(); web(header,w-3,1,110,-1); header.create_image(38,37,image=header._agf_emblem)
        a=header.create_text(83,11,text='AIRGAP',anchor='nw',fill=FG,font=('Segoe UI',20,'bold italic'))
        header.create_text(header.bbox(a)[2]+10,11,text='FORENSICS',anchor='nw',fill=RED,font=('Segoe UI',20,'bold italic'))
        header.create_text(85,49,text=subtitle,anchor='nw',fill=MUTED,font=('Segoe UI',10))
        header.create_line(0,75,w,75,fill=RED,width=2)
    header.bind('<Configure>',draw); header.pack(fill='x'); return header
