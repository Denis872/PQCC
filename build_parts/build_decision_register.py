# -*- coding: utf-8 -*-
"""Build the PQCC implementation decision register workbook."""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from openpyxl import Workbook
from openpyxl.formatting.rule import FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from rows_part1 import ROWS as ROWS_BASE
from rows_vault import ROWS_VAULT
from decisions_p0 import DECISIONS

ROWS = list(ROWS_BASE) + list(ROWS_VAULT)

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "PQCC_decision_register_raw.xlsx")

HEADERS = [
    ("ID", 8),
    ("Домен", 27),
    ("Вопрос", 58),
    ("Варианты", 36),
    ("Рекомендация", 40),
    ("Обоснование", 52),
    ("Цена ошибки", 12),
    ("Обратимость", 15),
    ("Когда решать", 11),
    ("Блокирует", 24),
    ("Владелец", 15),
    ("Статус", 12),
    ("Как проверить", 26),
    ("Принятое решение", 40),
    ("Дата", 11),
    ("Кто утвердил", 14),
    ("ADR / ссылка", 16),
]

DOMAIN_FILLS = ["EDF2FA", "FDF3EA", "ECF7F0", "F7EFF9", "FFF9E6", "EAF5F8"]
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
BODY_FONT = Font(name="Calibri", size=10)
ID_FONT = Font(name="Calibri", size=10, bold=True, color="1F3864")
TITLE_FONT = Font(name="Calibri", size=18, bold=True, color="1F3864")
SECTION_FONT = Font(name="Calibri", size=12, bold=True, color="1F3864")
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP_TOP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center", wrap_text=True)


def plural(n, one, few, many):
    n10, n100 = n % 10, n % 100
    if n10 == 1 and n100 != 11:
        return one
    if 2 <= n10 <= 4 and not (12 <= n100 <= 14):
        return few
    return many


def build_register(wb):
    ws = wb.active
    ws.title = "Реестр решений"
    ws.sheet_properties.tabColor = "1F3864"

    for col, (title, width) in enumerate(HEADERS, start=1):
        cell = ws.cell(row=1, column=col, value=title)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = CENTER
        cell.border = BORDER
        ws.column_dimensions[get_column_letter(col)].width = width
    ws.row_dimensions[1].height = 36

    domains = list(dict.fromkeys(r[0] for r in ROWS))
    fill_by_domain = {d: PatternFill("solid", fgColor=DOMAIN_FILLS[i % len(DOMAIN_FILLS)])
                      for i, d in enumerate(domains)}

    counters = {}
    row_idx = 2
    for row in ROWS:
        dom, q, opts, rec, why, cost, rev, phase, blocks, owner, verify = row
        code = dom.split(".")[0]
        counters[code] = counters.get(code, 0) + 1
        rid = "%s-%02d" % (code, counters[code])

        values = [rid, dom, q, opts, rec, why, cost, rev, phase, blocks, owner, "Открыт", verify,
                  None, None, None, None]
        dec = DECISIONS.get(rid)
        if dec:
            values[13], values[11], values[14], values[15], values[16] = dec
        for col, value in enumerate(values, start=1):
            cell = ws.cell(row=row_idx, column=col, value=value)
            cell.font = BODY_FONT
            cell.border = BORDER
            cell.alignment = CENTER if col in (1, 7, 8, 9, 12, 15, 16) else WRAP_TOP
        ws.cell(row=row_idx, column=1).font = ID_FONT
        ws.cell(row=row_idx, column=2).fill = fill_by_domain[dom]
        ws.cell(row=row_idx, column=1).fill = fill_by_domain[dom]
        ws.cell(row=row_idx, column=15).number_format = "DD.MM.YYYY"

        lines = 1
        for col, width in ((3, 58), (4, 36), (5, 40), (6, 52), (10, 24), (13, 26), (14, 40)):
            text = str(values[col - 1] or "")
            lines = max(lines, math.ceil(len(text) / max(1.0, width * 1.02)))
        ws.row_dimensions[row_idx].height = min(130, max(19, lines * 13.4 + 6))
        row_idx += 1

    last = row_idx - 1
    ws.auto_filter.ref = "A1:Q%d" % last
    ws.freeze_panes = "C2"
    ws.sheet_view.zoomScale = 90

    dv_status = DataValidation(type="list", formula1='"Открыт,В работе,Решён,Отложен,Снят"', allow_blank=True)
    dv_cost = DataValidation(type="list", formula1='"Высокая,Средняя,Низкая"', allow_blank=True)
    dv_rev = DataValidation(type="list", formula1='"Односторонняя,Дорогая,Обратимая"', allow_blank=True)
    dv_phase = DataValidation(type="list", formula1='"P0,P1,P2,P3,P4,P5,P6,P7,v2"', allow_blank=True)
    for dv, rng in ((dv_status, "L2:L%d" % (last + 200)), (dv_cost, "G2:G%d" % (last + 200)),
                    (dv_rev, "H2:H%d" % (last + 200)), (dv_phase, "I2:I%d" % (last + 200))):
        ws.add_data_validation(dv)
        dv.add(rng)

    ws.conditional_formatting.add(
        "H2:H%d" % last,
        FormulaRule(formula=['$H2="Односторонняя"'], fill=PatternFill("solid", fgColor="FFC7CE"),
                    font=Font(color="9C0006", bold=True), stopIfTrue=False))
    ws.conditional_formatting.add(
        "L2:L%d" % last,
        FormulaRule(formula=['$L2="Решён"'], fill=PatternFill("solid", fgColor="C6EFCE"),
                    font=Font(color="006100"), stopIfTrue=False))
    ws.conditional_formatting.add(
        "L2:L%d" % last,
        FormulaRule(formula=['$L2="Снят"'], fill=PatternFill("solid", fgColor="E7E6E6"),
                    font=Font(color="595959"), stopIfTrue=False))
    ws.conditional_formatting.add(
        "N2:N%d" % last,
        FormulaRule(formula=['AND($L2="Решён",$N2="")'],
                    fill=PatternFill("solid", fgColor="FFEB9C"),
                    font=Font(color="9C6500", bold=True), stopIfTrue=False))

    ws.page_setup.orientation = "landscape"
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 2
    ws.page_setup.fitToHeight = 0
    return ws, last, domains


def build_summary(wb, last, domains):
    ws = wb.create_sheet("Сводка")
    ws.sheet_properties.tabColor = "548235"
    ws.sheet_view.showGridLines = False
    for col, width in (("A", 40), ("B", 14), ("C", 13), ("D", 13)):
        ws.column_dimensions[col].width = width

    ref = "'Реестр решений'!"
    col_a = "%s$A$2:$A$%d" % (ref, last)
    col_b = "%s$B$2:$B$%d" % (ref, last)
    col_g = "%s$G$2:$G$%d" % (ref, last)
    col_h = "%s$H$2:$H$%d" % (ref, last)
    col_i = "%s$I$2:$I$%d" % (ref, last)
    col_l = "%s$L$2:$L$%d" % (ref, last)
    col_n = "%s$N$2:$N$%d" % (ref, last)

    ws["A1"] = "Сводка по реестру решений"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = "Считается формулами по листу «Реестр решений»; обновляется при изменении статусов и решений."
    ws["A2"].font = Font(size=9, italic=True, color="595959")

    metrics = [
        ("Всего вопросов", "=COUNTA(%s)" % col_a, True, None),
        ("Решено", '=COUNTIF(%s,"Решён")' % col_l, False, None),
        ("В работе", '=COUNTIF(%s,"В работе")' % col_l, False, None),
        ("Открыто", '=COUNTIF(%s,"Открыт")' % col_l, False, None),
        ("Отложено", '=COUNTIF(%s,"Отложен")' % col_l, False, None),
        ("Снято", '=COUNTIF(%s,"Снят")' % col_l, False, None),
        ("Доля решённых", "=IF(B5=0,0,B6/B5)", True, "0%"),
        ("Решено с записью решения", '=COUNTIFS(%s,"Решён",%s,"<>")' % (col_l, col_n), False, None),
        ("Решено без записи", "=B6-B12", False, None),
    ]

    head = lambda cell, text: _header(ws, cell, text)
    head("A4", "Показатель")
    head("B4", "Значение")
    r = 5
    for label, formula, bold, fmt in metrics:
        _line(ws, r, label, formula, bold, fmt)
        r += 1
    ws["A14"] = "«Решено без записи» должно быть нулём: статус без решения — забытая запись."
    ws["A14"].font = Font(size=9, italic=True, color="9C6500")

    r = 16
    head("A%d" % r, "Цена ошибки")
    head("B%d" % r, "Кол-во")
    for label in ("Высокая", "Средняя", "Низкая"):
        r += 1
        _line(ws, r, label, '=COUNTIF(%s,"%s")' % (col_g, label))

    r = 21
    head("A%d" % r, "Обратимость")
    head("B%d" % r, "Кол-во")
    for label in ("Односторонняя", "Дорогая", "Обратимая"):
        r += 1
        _line(ws, r, label, '=COUNTIF(%s,"%s")' % (col_h, label))
    r += 1
    ws["A%d" % r] = "Односторонние — красным в реестре"
    ws["A%d" % r].font = Font(size=9, italic=True, color="9C0006")

    r = 28
    head("A%d" % r, "Фаза")
    head("B%d" % r, "Кол-во")
    for label in ("P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "v2"):
        r += 1
        _line(ws, r, label, '=COUNTIF(%s,"%s")' % (col_i, label))

    r = 40
    head("A%d" % r, "Домен")
    head("B%d" % r, "Всего")
    head("C%d" % r, "Решено")
    head("D%d" % r, "Доля")
    for dom in domains:
        r += 1
        ws.cell(row=r, column=1, value=dom).font = Font(size=10)
        ws.cell(row=r, column=1).border = BORDER
        ws.cell(row=r, column=1).alignment = Alignment(vertical="center")
        ws.cell(row=r, column=2, value="=COUNTIF(%s,$A%d)" % (col_b, r))
        ws.cell(row=r, column=3, value='=COUNTIFS(%s,$A%d,%s,"Решён")' % (col_b, r, col_l))
        ws.cell(row=r, column=4, value="=IF(B%d=0,0,C%d/B%d)" % (r, r, r))
        for col in (2, 3, 4):
            c = ws.cell(row=r, column=col)
            c.border = BORDER
            c.font = Font(size=10)
            c.alignment = Alignment(horizontal="center", vertical="center")
        ws.cell(row=r, column=4).number_format = "0%"
    return ws


def _header(ws, cell, text):
    ws[cell] = text
    ws[cell].font = Font(bold=True, color="FFFFFF", size=10)
    ws[cell].fill = HEADER_FILL
    ws[cell].alignment = CENTER
    ws[cell].border = BORDER


def _line(ws, row, label, value, bold=False, fmt=None):
    ws.cell(row=row, column=1, value=label).font = Font(bold=bold, size=10)
    ws.cell(row=row, column=1).border = BORDER
    ws.cell(row=row, column=1).alignment = Alignment(vertical="center")
    c = ws.cell(row=row, column=2, value=value)
    c.border = BORDER
    c.font = Font(bold=bold, size=10)
    c.alignment = Alignment(horizontal="center", vertical="center")
    if fmt:
        c.number_format = fmt


def build_doors(wb, rows):
    ws = wb.create_sheet("Односторонние двери")
    ws.sheet_properties.tabColor = "C00000"
    ws["A1"] = "Односторонние двери: решения, которые почти нельзя отменить"
    ws["A1"].font = Font(size=15, bold=True, color="9C0006")
    ws["A2"] = ("Подмножество реестра, отфильтрованное по колонке «Обратимость». "
                "Закрывать первыми: ошибка здесь стоит переписывания системы.")
    ws["A2"].font = Font(size=9, italic=True, color="595959")

    cols = [("ID", 8), ("Домен", 28), ("Вопрос", 60), ("Рекомендация", 44), ("Фаза", 9), ("Что блокирует", 26)]
    for col, (title, width) in enumerate(cols, start=1):
        cell = ws.cell(row=4, column=col, value=title)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = CENTER
        cell.border = BORDER
        ws.column_dimensions[get_column_letter(col)].width = width
    ws.row_dimensions[4].height = 26

    counters = {}
    order = []
    for row in rows:
        if row[6] != "Односторонняя":
            continue
        dom = row[0]
        code = dom.split(".")[0]
        counters[code] = counters.get(code, 0) + 1
        order.append(("%s-%02d" % (code, counters[code]), dom, row[1], row[3], row[7], row[8]))

    r = 5
    for item in order:
        for col, value in enumerate(item, start=1):
            cell = ws.cell(row=r, column=col, value=value)
            cell.font = BODY_FONT
            cell.border = BORDER
            cell.alignment = CENTER if col in (1, 5) else WRAP_TOP
        ws.cell(row=r, column=1).font = ID_FONT
        lines = max(math.ceil(len(item[2]) / 60.0), math.ceil(len(item[3]) / 44.0), 1)
        ws.row_dimensions[r].height = min(96, max(19, lines * 13.4 + 6))
        r += 1

    ws.freeze_panes = "A5"
    ws.auto_filter.ref = "A4:F%d" % (r - 1)
    ws.page_setup.orientation = "landscape"
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    return ws, len(order)


def build_guide(wb, total, door_count):
    ws = wb.create_sheet("Инструкция", 0)
    ws.sheet_properties.tabColor = "2E75B6"
    ws.sheet_view.showGridLines = False
    ws.column_dimensions["A"].width = 3
    ws.column_dimensions["B"].width = 30
    ws.column_dimensions["C"].width = 96

    def para(row, text, height=None):
        cell = ws.cell(row=row, column=3, value=text)
        cell.font = Font(size=10)
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        ws.row_dimensions[row].height = height or max(18, math.ceil(len(text) / 96.0) * 14 + 6)

    def section(row, title):
        ws.cell(row=row, column=2, value=title).font = SECTION_FONT
        ws.cell(row=row, column=2).alignment = Alignment(vertical="center")

    ws["B1"] = "PQCC: реестр решений по реализации"
    ws["B1"].font = TITLE_FONT
    ws["B2"] = ("Версия 0.3 · 4 декабря 2026 · %d %s в 23 доменах\n"
                "Цель: некастодиальное постквантовое хранилище на Arbitrum One (Stylus, ML-DSA). "
                "L1 — Phase 3 по гейтам, см. GOAL.md."
                % (total, plural(total, "вопрос", "вопроса", "вопросов")))
    ws["B2"].font = Font(size=10, color="595959")
    ws["B2"].alignment = Alignment(wrap_text=True, vertical="top")
    ws.merge_cells("B2:C2")
    ws.row_dimensions[2].height = 40

    section(4, "Зачем это")
    para(5, "Криптопроекты тонут не в математике, а в нерешённых мелких вопросах, которые всплывают "
            "на четвёртом месяце. Здесь каждое решение зафиксировано заранее: варианты, рекомендация, "
            "цена ошибки, обратимость и способ проверки. Заполняйте статус и решение — сводка пересчитается.")

    section(7, "Куда записывать принятое решение")
    kb = [
        ("1. В реестре.", "Колонки N–Q: «Принятое решение» (что именно выбрано), «Дата», "
                          "«Кто утвердил», «ADR / ссылка». Этого достаточно для 80% вопросов."),
        ("2. В ADR.", "Для дорогих и необратимых решений — файл docs/adr/NNNN-kebab-case.md по шаблону "
                      "0000-template.md: контекст, альтернативы, последствия. В колонке Q — ссылка на ADR."),
        ("3. В сводке.", "Ничего писать не нужно: лист «Сводка» считает статусы и полноту записей формулами."),
    ]
    r = 8
    for lead, text in kb:
        ws.cell(row=r, column=2, value=lead).font = Font(bold=True, size=10)
        ws.cell(row=r, column=2).alignment = Alignment(vertical="top")
        para(r, text)
        r += 1

    ws.cell(row=r, column=2, value="Правила").font = Font(bold=True, size=10, color="9C0006")
    rules = [
        "Статус «Решён» с пустой колонкой N подсвечивается жёлтым: это не решение, а забытая запись.",
        "«Рекомендация» не перезаписывается. Если выбрали другое — пишите в N и объясните в ADR.",
        "Формат записи: «Вариант B: форк CometBFT» — не «решили» и не «да».",
        "Одна строка = одно решение. Если решение меняет предыдущее — новый ADR со ссылкой «supersedes».",
    ]
    r += 1
    for rule in rules:
        ws.cell(row=r, column=2, value="•").alignment = Alignment(horizontal="right", vertical="top")
        para(r, rule, height=20)
        r += 1

    r += 1
    section(r, "Как пользоваться")
    r += 1
    tips = [
        "Фильтр «Статус» = «Открыт» и «Когда решать» = P0 — это работа первой недели.",
        "Сначала закрывайте «Высокая» цена ошибки и «Односторонняя» обратимость.",
        "«Как проверить» — обязательство: решение без POC или бенчмарка остаётся гипотезой.",
        "Лист «Односторонние двери» — 10 минут перед каждым комитетом.",
        "Сводка на формулах: если просмотрщик не пересчитывает, откройте книгу в Excel или LibreOffice.",
    ]
    for tip in tips:
        ws.cell(row=r, column=2, value="•").alignment = Alignment(horizontal="right", vertical="top")
        para(r, tip, height=20)
        r += 1

    r += 1
    section(r, "Колонки")
    r += 1
    legend = [
        ("ID", "Номер для ссылок в ADR, тикетах и коммитах."),
        ("Домен", "Блок решений: стратегия, подписи, KEM, хеши, VM, консенсус, сеть, мемпул, состояние, транзакции, кошелёк, API, токеномика, управление, безопасность, стек, DevOps, тесты, юридика, команда, миграция."),
        ("Вопрос", "Формулировка именно решения, а не темы для обсуждения."),
        ("Варианты", "Допустимые альтернативы; если вариант не указан — он не рассматривался."),
        ("Рекомендация", "Мнение по умолчанию. Не перезаписывается: это история исходной позиции."),
        ("Обоснование", "Критерий выбора: цена, риск, скорость, совместимость."),
        ("Цена ошибки", "Высокая — переделка архитектуры или потеря денег; Средняя — недели работы; Низкая — косметика."),
        ("Обратимость", "Односторонняя — отменить почти нельзя; Дорогая — можно ценой переписывания; Обратимая — решается конфигом."),
        ("Когда решать", "Фаза, до конца которой решение закрывается (P0–P7; v2 — после мейннета)."),
        ("Блокирует", "Что нельзя начать, пока решение не принято."),
        ("Владелец", "Роль, а не человек: при смене состава ответственность не теряется."),
        ("Статус", "Открыт / В работе / Решён / Отложен / Снят — выпадающий список."),
        ("Как проверить", "POC, бенчмарк, аудит или тест, подтверждающий выбор."),
        ("Принятое решение", "Главная колонка: что выбрано. Заполняется в момент решения, не задним числом."),
        ("Дата", "Дата принятия. Нужна, чтобы понимать, какие решения старше текущего контекста."),
        ("Кто утвердил", "Роль или имя: кто несёт ответственность за выбор."),
        ("ADR / ссылка", "Номер ADR или ссылка на тикет/протокол встречи с обоснованием."),
    ]
    for name, text in legend:
        c = ws.cell(row=r, column=2, value=name)
        c.font = Font(bold=True, size=10)
        c.alignment = Alignment(vertical="top")
        para(r, text)
        r += 1

    r += 1
    section(r, "12 решений, которые закрывают до Phase 1")
    r += 1
    top = [
        ("A-01", "Vault на Arbitrum One, а не L1 — определяет всё остальное"),
        ("W-01", "Ключи только у клиента — иначе это кастодиан с лицензией"),
        ("V-01", "Верификатор влезает в 24 КБ — без этого продукта нет"),
        ("V-02", "ML-DSA-44 по умолчанию, 65 для крупных хранилищ"),
        ("E-01", "Solidity vault плюс Stylus verifier — определяет стек"),
        ("W-02", "Мультисиг 2/3 — иначе фонды не придут"),
        ("W-05", "Граница защиты опубликована — иначе обвинят в обмане"),
        ("V-05", "Immutable core без proxy — главное trust-предположение"),
        ("A-10", "Гейты спроса: $5M TVL — иначе L1 не запускаем"),
        ("O-01", "Два аудита и контест — определяют дату запуска"),
        ("S-01", "Операционная компания без фонда — дешевле и быстрее"),
        ("W-06", "Монетизация 0.05–0.1% в год — проверяется интервью"),
    ]
    for rid, text in top:
        c = ws.cell(row=r, column=2, value=rid)
        c.font = ID_FONT
        c.alignment = Alignment(vertical="center")
        ws.cell(row=r, column=3, value=text).font = Font(size=10)
        r += 1

    r += 1
    section(r, "Ограничения")
    para(r + 1, "Реестр не заменяет спеку и ADR: он фиксирует, что нужно решить, а не как именно. "
                "Числа в рекомендациях — гипотезы из PLAN.md, их надо подтвердить бенчмарками. "
                "Юридические пункты требуют консультации юриста в юрисдикции фонда.", height=56)
    return ws


def main():
    bad = [r for r in ROWS if len(r) != 11]
    if bad:
        raise SystemExit("bad row length: %r" % (bad[0],))

    wb = Workbook()
    ws, last, domains = build_register(wb)
    build_summary(wb, last, domains)
    _, door_count = build_doors(wb, ROWS)
    build_guide(wb, last - 1, door_count)
    wb.calculation.fullCalcOnLoad = True
    wb.active = 0
    wb.save(OUT)
    print("rows:", len(ROWS), "last:", last, "domains:", len(domains), "doors:", door_count)
    print("saved:", OUT)


if __name__ == "__main__":
    main()
