#pragma once
#include <QtWidgets>

class DektesDialog final : public QDialog {
    QTreeWidget *grid = new QTreeWidget(this);
    QLabel *summary = new QLabel(this), *subtitle = new QLabel(this);
    QPlainTextEdit *detail = new QPlainTextEdit(this);
    QLineEdit *search = new QLineEdit(this);
    QComboBox *filter = new QComboBox(this);
    QPushButton *closeBtn = new QPushButton(this);
    QProgressBar *progress = new QProgressBar(this);
    QList<QJsonArray> rows;
    QString protocol, failure;
    bool invalid = false;
    const QMap<QString, QString> labels{
        {"visible","Exposé"},{"blocked","Refusé"},{"absent","Absent"},{"info","Constat"},
        {"unknown","Incertain"},{"skip","Non testé"},{"lab","Labo seul"}};

    void refresh() {
        QTreeWidgetItem *first = nullptr;
        int count = 0;
        for (int i=0; i<grid->topLevelItemCount(); ++i) {
            auto *item=grid->topLevelItem(i);
            const auto code=item->data(0,Qt::UserRole).toString();
            const auto desc=item->data(0,Qt::UserRole+1).toString();
            const auto mode=filter->currentData().toString();
            const bool show=(mode.isEmpty() || code==mode || (mode=="values" && item->data(0,Qt::UserRole+3).toBool())
                             || (mode=="diff" && item->data(0,Qt::UserRole+2).toBool()))
                && desc.contains(search->text().trimmed(), Qt::CaseInsensitive);
            item->setHidden(!show);
            if (show) { if (!first) first=item; ++count; }
        }
        grid->setHeaderLabel(QStringLiteral("Contrôle  ·  %1").arg(count));
        grid->setCurrentItem(first);
        if (first) grid->scrollToItem(first,QAbstractItemView::PositionAtTop);
        else detail->setPlainText("Aucun résultat pour cette recherche.");
    }

public:
    explicit DektesDialog(QWidget *parent) : QDialog(parent) {
        setWindowTitle("Antyx  ·  Dektès");
        setObjectName("dektesDialog");
        resize(900,620);
        setMinimumSize(640,450);
        auto *layout=new QVBoxLayout(this);
        layout->setContentsMargins(18,16,18,14);
        layout->setSpacing(10);
        summary->setObjectName("privacyScore");
        summary->setStyleSheet("font-size:17px;font-weight:600;color:#f2e7d4");
        subtitle->setStyleSheet("color:#b4ccc9");
        for (auto *label : {summary,subtitle}) {
            label->setWordWrap(true);
            label->setTextFormat(Qt::PlainText);
            layout->addWidget(label);
        }
        progress->setRange(0,0);
        progress->setFixedHeight(4);
        progress->setTextVisible(false);
        layout->addWidget(progress);
        auto *bar=new QHBoxLayout;
        search->setPlaceholderText("Rechercher un contrôle, une catégorie ou une valeur…");
        search->setClearButtonEnabled(true);
        bar->addWidget(search,1);
        filter->addItem("Tous les résultats","");
        filter->addItem("États différents","diff");
        filter->addItem("Valeurs différentes","values");
        for (const auto &key : {"visible","blocked","unknown","lab","skip","absent","info"})
            filter->addItem(labels.value(key),key);
        bar->addWidget(filter);
        layout->addLayout(bar);
        grid->setObjectName("privacyResults");
        grid->setHeaderLabels({"Contrôle","Standard","Durci","Observation du profil durci"});
        grid->setRootIsDecorated(false);
        grid->setUniformRowHeights(true);
        grid->setColumnWidth(0,255);
        grid->setColumnWidth(1,148);
        grid->setColumnWidth(2,188);
        grid->setSelectionMode(QAbstractItemView::SingleSelection);
        grid->setStyleSheet("QTreeWidget::item{height:27px;padding:0 4px;}");
        layout->addWidget(grid,1);
        detail->setObjectName("privacyDetail");
        detail->setReadOnly(true);
        detail->setStyleSheet("font-family:sans-serif;font-size:13px;");
        detail->setMinimumHeight(92);
        detail->setMaximumHeight(135);
        layout->addWidget(detail);
        auto *bottom=new QHBoxLayout;
        auto *note=new QLabel("Deux profils Firefox temporaires sans fenêtre. Aucun accès au profil personnel.");
        note->setWordWrap(true);
        note->setStyleSheet("color:#9fb0b4;font-size:12px");
        bottom->addWidget(note,1);
        bottom->addWidget(closeBtn);
        layout->addLayout(bottom);
        connect(closeBtn,&QPushButton::clicked,this,&QDialog::reject);
        connect(this,&QDialog::finished,this,[this]{
            rows.clear(); grid->clear(); search->clear(); detail->clear();
        });
        connect(search,&QLineEdit::textChanged,this,[this]{refresh();});
        connect(filter,&QComboBox::currentIndexChanged,this,[this]{refresh();});
        connect(grid,&QTreeWidget::currentItemChanged,this,[this](QTreeWidgetItem *item){
            if (item) detail->setPlainText(item->data(0,Qt::UserRole+1).toString());
        });
    }

    void begin(bool live, const QString &route) {
        rows.clear(); protocol.clear(); invalid=false;
        grid->clear(); search->clear(); filter->setCurrentIndex(0);
        search->setEnabled(false); filter->setEnabled(false);
        summary->setText("Dektès   ·   Analyse en cours");
        grid->setHeaderLabels({"Contrôle",live ? "Avant · Direct" : "Standard local",
                               live ? "Après · " + route : QString("Durci local"),"Valeurs avant → après"});
        failure.clear();
        subtitle->setText(live ? "Préparation de la comparaison…" : "Analyse locale sans accès Internet.");
        detail->setPlainText("Les 127 contrôles apparaîtront à la fin de la comparaison.");
        closeBtn->setText("Annuler");
        progress->show();
        show(); raise();
    }

    void ingest(const QByteArray &line) {
        if (line=="STAGE gateway") {
            subtitle->setText("Vérification de la sortie sélectionnée…");
            failure="Sortie indisponible. Vérifiez les relais SOCKS5 et les règles réseau. Le test direct n’a pas démarré.";
        } else if (line=="STAGE before") {
            subtitle->setText("1 / 2   ·   Firefox standard en direct");
            failure="Référence directe interrompue. Le second test n’a pas démarré.";
        } else if (line=="STAGE after") {
            subtitle->setText("2 / 2   ·   " + grid->headerItem()->text(2));
            failure="Second test interrompu. Aucune nouvelle tentative en direct.";
        } else if (line.startsWith("DONE ")) {
            if (!protocol.isEmpty() || rows.size()!=127 || (line!="DONE HTTP" && line!="DONE HTTPS")) invalid=true;
            else protocol=QString::fromLatin1(line.mid(5));
        } else if (line.startsWith("ROW ")) {
            auto row=QJsonDocument::fromJson(line.mid(4)).array();
            if (row.size()!=3 || rows.size()>=127 || row[0].toInt(-1)!=rows.size()) {invalid=true;return;}
            for (int c : {1,2}) {
                auto cell=row.at(c).toArray();
                if (cell.size()!=2 || !labels.contains(cell[0].toString()) ||
                    !cell[1].isString() || cell[1].toString().size()>1024) {invalid=true;return;}
            }
            rows.append(row);
        }
    }

    bool finish(bool success) {
        progress->hide(); closeBtn->setText("Fermer");
        QFile catalogue(":/dektes/docs/observations.txt");
        QString group;
        int i=0, exposed=0, refused=0, uncertain=0, lab=0, skipped=0, changes=0;
        if (success && !invalid && !protocol.isEmpty() && catalogue.open(QIODevice::ReadOnly)) {
            while (!catalogue.atEnd()) {
                auto line=QString::fromUtf8(catalogue.readLine()).trimmed();
                if (line.startsWith('@')) {group=line.mid(1);continue;}
                auto fields=line.split('|');
                if (fields.size()!=5 || i>=rows.size()) {invalid=true;break;}
                auto row=rows.at(i++);
                auto a=row.at(1).toArray(), b=row.at(2).toArray();
                auto old=a[0].toString(), code=b[0].toString();
                exposed+=code=="visible"; refused+=code=="blocked"; uncertain+=code=="unknown";
                lab+=code=="lab"; skipped+=code=="skip"; changes+=old!=code;
                auto left=a[1].toString().simplified(), right=b[1].toString().simplified();
                auto *item=new QTreeWidgetItem(grid,{fields[3],labels.value(old),labels.value(code),
                    left==right ? right : left + " → " + right});
                QString explanation=fields[4];
                if (code=="lab") explanation="Témoin local uniquement. Ce contrôle ne mesure pas votre connexion Internet. "+explanation;
                else if (code=="unknown") explanation="Résultat incertain. Impossible de conclure à une protection. "+explanation;
                else if (code=="absent") explanation="Le profil durci ne fournit pas ce signal. "+explanation;
                else if (code=="visible") explanation="Une page peut lire cette information. "+explanation;
                const auto description=QStringLiteral("%1   ·   %2   /   %3\n%9 (%4) — %5\n%10 (%6) — %7\n%8")
                    .arg(QString::number(i),group,fields[3],labels.value(old),left,labels.value(code),right,explanation,grid->headerItem()->text(1),grid->headerItem()->text(2));
                item->setData(0,Qt::UserRole,code);
                item->setData(0,Qt::UserRole+1,description);
                item->setData(0,Qt::UserRole+2,old!=code);
                item->setData(0,Qt::UserRole+3,left!=right);
                if (code=="visible") item->setForeground(2,QColor("#efb16b"));
                if (code=="blocked") item->setForeground(2,QColor("#85d5c2"));
                if (old!=code) {auto f=item->font(2);f.setBold(true);item->setFont(2,f);}
            }
        }
        rows.clear();
        if (invalid || i!=127) {
            grid->clear();
            summary->setText("Analyse interrompue");
            subtitle->setText("Aucun bilan complet reçu.");
            detail->setPlainText(failure.isEmpty() ? QString("Vérifiez Firefox, Node.js et la route réseau choisie dans Antyx.") : failure);
            return false;
        }
        summary->setText(QStringLiteral("Dektès   ·   %1 / 127 interprétables     %2 exposés     %3 refusés")
                         .arg(127-uncertain-lab-skipped).arg(exposed).arg(refused));
        subtitle->setText(QStringLiteral("Profil durci   ·   %1 états différents   ·   %2 incertains   ·   %3 en laboratoire seul   ·   %4 non testés   ·   %5 local")
                          .arg(changes).arg(uncertain).arg(lab).arg(skipped).arg(protocol));
        search->setEnabled(true); filter->setEnabled(true);
        refresh();
        for (int n=0; n<grid->topLevelItemCount(); ++n) {
            auto *item=grid->topLevelItem(n);
            if (item->data(0,Qt::UserRole+2).toBool() && item->text(1)==labels.value("visible")) {
                grid->setCurrentItem(item);
                break;
            }
        }
        return true;
    }
};
