import PDFDocument from 'pdfkit';
import { buffer } from 'node:stream/consumers';

const fecha = new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/Mexico_City', month: '2-digit', day: '2-digit', year: 'numeric'
});

const generarPdfEnvio = envio => {
    const doc = new PDFDocument({ size: 'LETTER', margin: 40, info: { Title: 'SHIPPING' } });
    const contenido = buffer(doc);
    const azul = '#1b2944';
    const verde = '#10665e';
    let pagina = 0;
    let y;

    const iniciarPagina = () => {
        if (pagina++) doc.addPage();
        doc.font('Helvetica').fontSize(9).fillColor('#64748b')
            .text('Page ' + pagina, 40, 734, { align: 'right' });
        y = 40;
    };

    iniciarPagina();
    doc.font('Helvetica-Bold').fontSize(10).fillColor(verde).text('SATX LAB', 40, y)
        .fontSize(24).fillColor(azul).text('SHIPPING', 40, y + 16)
        .fontSize(10).fillColor(verde).text('TOTAL JOBS', 430, y, { align: 'right' })
        .fontSize(24).fillColor(azul).text(String(envio.cantidad), 430, y + 16, { align: 'right' });
    doc.font('Helvetica').fontSize(11).fillColor('#425570')
        .text('Ship date: ' + fecha.format(envio.fecha_envio), 40, y + 55)
        .text('Operator: ' + envio.operador.nombre, 205, y + 55, { width: 367 });
    y = doc.y;

    for (const seccion of envio.secciones) {
        const { trabajos, guia, nombre, cantidad } = seccion;
        const color = seccion.tipo === 'TMEC' ? verde : azul;
        const alto = guia?.length > 60 ? 64 : 52;
        // Mantiene la guía y la primera fila juntas aunque cambie la página.
        if (y + 16 + alto + (cantidad ? 26 : 0) > 716) iniciarPagina();
        else y += 16;
        doc.roundedRect(40, y, 532, alto, 5).fill(seccion.tipo === 'TMEC' ? '#eaf5f2' : '#eef2f8');
        doc.font('Helvetica-Bold').fontSize(12).fillColor(color)
            .text(nombre, 52, y + 10)
            .text('Jobs: ' + cantidad, 420, y + 10, { width: 140, align: 'right' });
        doc.font('Courier').fontSize(10).fillColor(azul)
            .text(guia ? 'Tracking number: ' + guia.match(/.{1,60}/g).join('\n') : 'No jobs · No tracking number', 52, y + 29);
        y += alto;

        const columnas = trabajos.some(item => item.trabajo.length > 18) ? 1 : 4;
        const ancho = 532 / columnas;
        for (let i = 0; i < cantidad; i += columnas) {
            if (y + 26 > 716) iniciarPagina();
            if ((i / columnas) % 2) doc.rect(40, y, 532, 26).fill('#f6f8fb');
            doc.font('Courier-Bold').fontSize(10).fillColor(azul);
            trabajos.slice(i, i + columnas).forEach(({ trabajo }, columna) => {
                doc.text(trabajo, 52 + columna * ancho, y + 9, { lineBreak: false });
            });
            y += 26;
        }
    }
    doc.end();
    return contenido;
};

export default generarPdfEnvio;
