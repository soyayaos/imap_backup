package main

import (
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
)

type Attachment struct {
	Filename string
	Data     []byte
}

type IMAPBackup struct {
	client       *client.Client
	err          error
	foldersSize  uint32
	host         string
	login        string
	messagesSize uint32
	output       string
	password     string
	port         uint16
	security     string // STARTTLS, SSL or PLAIN
	status       *imap.MailboxStatus
}

func (r *IMAPBackup) backup() {
	log.Println("Started")

	r.connect()
	defer func() {
		_ = r.client.Logout()
	}()

	folders := make(chan *imap.MailboxInfo, r.foldersSize)
	r.err = r.client.List("", "*", folders)
	r.checkErr()

	for folder := range folders {
		r.backupFolder(folder.Name)
	}

	log.Println("Ended")
}

func (r *IMAPBackup) backupFolder(folder string) {
	log.Println("Backing up folder", folder)
	r.status, r.err = r.client.Select(folder, true)
	r.checkErr()
	log.Println("  Found", r.status.Messages, "messages")

	if r.status.Messages == 0 {
		return
	}

	seqSet := new(imap.SeqSet)
	seqSet.AddRange(1, r.status.Messages)
	section := &imap.BodySectionName{}
	items := []imap.FetchItem{section.FetchItem(), imap.FetchEnvelope, imap.FetchInternalDate}

	messages := make(chan *imap.Message, r.messagesSize)
	r.err = r.client.Fetch(seqSet, items, messages)
	r.checkErr()

	count := 0
	for message := range messages {
		r.saveMessage(message, section, folder)
		r.checkErr()
		count++
	}

	log.Println("  Saved", count, "messages")
}

func (r *IMAPBackup) base64Decode(dst, src []byte) (int, error) {
	filtered := make([]byte, 0, len(src))
	for _, b := range src {
		if b != '\n' && b != '\r' && b != ' ' && b != '\t' {
			filtered = append(filtered, b)
		}
	}

	const decodeMap = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var decode [256]byte
	for i := range decode {
		decode[i] = 0xFF
	}
	for i := 0; i < len(decodeMap); i++ {
		decode[decodeMap[i]] = byte(i)
	}

	n := 0
	for i := 0; i < len(filtered); {
		var val uint32
		var count int

		for count = 0; count < 4 && i < len(filtered); count++ {
			c := filtered[i]
			i++
			if c == '=' {
				break
			}
			v := decode[c]
			if v == 0xFF {
				continue
			}
			val = val<<6 | uint32(v)
			count++
			if count == 4 {
				break
			}
			count--
		}

		switch count {
		case 4:
			dst[n] = byte(val >> 16)
			dst[n+1] = byte(val >> 8)
			dst[n+2] = byte(val)
			n += 3
		case 3:
			val <<= 6
			dst[n] = byte(val >> 16)
			dst[n+1] = byte(val >> 8)
			n += 2
		case 2:
			val <<= 12
			dst[n] = byte(val >> 16)
			n++
		}
	}

	return n, nil
}

func (r *IMAPBackup) checkErr() {
	if r.err != nil {
		log.Println("Error:", r.err.Error())
		os.Exit(1)
	}
}

func (r *IMAPBackup) connect() {
	addr := fmt.Sprintf("%s:%d", r.host, r.port)
	log.Println("Connecting to", addr)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: r.host,
	}

	switch r.security {
	case "SSL":
		r.client, r.err = client.DialTLS(addr, tlsConfig)
	case "STARTTLS":
		r.client, r.err = client.Dial(addr)
		r.checkErr()
		r.err = r.client.StartTLS(tlsConfig)
	case "PLAIN":
		r.client, r.err = client.Dial(addr)
	default:
		r.err = fmt.Errorf("unknown auth type: %s", r.security)
	}
	r.checkErr()
	log.Println("Connected")

	log.Println("Logging in")
	r.err = r.client.Login(r.login, r.password)
	r.checkErr()
	log.Println("Logged in")

}

func (r *IMAPBackup) decodeBytes(data []byte, encoding string) []byte {
	encoding = strings.ToLower(strings.TrimSpace(encoding))

	switch encoding {
	case "base64":
		decoded := make([]byte, len(data))
		n, err := r.base64Decode(decoded, data)
		if err != nil {
			return data
		}
		return decoded[:n]
	case "quoted-printable":
		reader := quotedprintable.NewReader(strings.NewReader(string(data)))
		decoded, err := io.ReadAll(reader)
		if err != nil {
			return data
		}
		return decoded
	default:
		return data
	}
}

func (r *IMAPBackup) decodeContent(content string, encoding string) string {
	return string(r.decodeBytes([]byte(content), encoding))
}

func (r *IMAPBackup) extractParts(msg *mail.Message) (htmlContent string, textContent string, attachments []Attachment) {
	contentType := msg.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "text/plain"
	}

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		body, _ := io.ReadAll(msg.Body)
		textContent = r.decodeContent(string(body), msg.Header.Get("Content-Transfer-Encoding"))
		return
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary != "" {
			htmlContent, textContent, attachments = r.parseMultipart(msg.Body, boundary)
		}
	} else if strings.HasPrefix(mediaType, "text/html") {
		body, _ := io.ReadAll(msg.Body)
		htmlContent = r.decodeContent(string(body), msg.Header.Get("Content-Transfer-Encoding"))
	} else if strings.HasPrefix(mediaType, "text/") {
		body, _ := io.ReadAll(msg.Body)
		textContent = r.decodeContent(string(body), msg.Header.Get("Content-Transfer-Encoding"))
	}

	return
}

func (r *IMAPBackup) formatAddresses(addrs []*imap.Address) string {
	var parts []string
	for _, addr := range addrs {
		if addr.PersonalName != "" {
			parts = append(parts, fmt.Sprintf("%s <%s>", addr.PersonalName, addr.Address()))
		} else {
			parts = append(parts, addr.Address())
		}
	}
	return strings.Join(parts, ", ")
}

func (r *IMAPBackup) getFilename(part *multipart.Part, params map[string]string) string {
	filename := part.FileName()
	if filename != "" {
		return filename
	}

	if name, ok := params["name"]; ok {
		return name
	}

	disposition := part.Header.Get("Content-Disposition")
	if disposition != "" {
		_, dispParams, err := mime.ParseMediaType(disposition)
		if err == nil {
			if name, ok := dispParams["filename"]; ok {
				return name
			}
		}
	}

	return "attachment"
}

func (r *IMAPBackup) parseMultipart(body io.Reader, boundary string) (htmlContent string, textContent string, attachments []Attachment) {
	mr := multipart.NewReader(body, boundary)

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		contentType := part.Header.Get("Content-Type")
		contentDisposition := part.Header.Get("Content-Disposition")
		transferEncoding := part.Header.Get("Content-Transfer-Encoding")

		mediaType, params, _ := mime.ParseMediaType(contentType)

		if strings.Contains(contentDisposition, "attachment") ||
			(contentDisposition != "" && strings.Contains(contentDisposition, "filename")) {
			filename := r.getFilename(part, params)
			data, _ := io.ReadAll(part)
			decodedData := r.decodeBytes(data, transferEncoding)
			attachments = append(attachments, Attachment{
				Filename: filename,
				Data:     decodedData,
			})
			continue
		}

		if strings.HasPrefix(mediaType, "multipart/") {
			nestedBoundary := params["boundary"]
			if nestedBoundary != "" {
				nestedHTML, nestedText, nestedAtt := r.parseMultipart(part, nestedBoundary)
				if nestedHTML != "" {
					htmlContent = nestedHTML
				}
				if nestedText != "" && textContent == "" {
					textContent = nestedText
				}
				attachments = append(attachments, nestedAtt...)
			}
		} else if strings.HasPrefix(mediaType, "text/html") {
			data, _ := io.ReadAll(part)
			htmlContent = r.decodeContent(string(data), transferEncoding)
		} else if strings.HasPrefix(mediaType, "text/plain") {
			data, _ := io.ReadAll(part)
			textContent = r.decodeContent(string(data), transferEncoding)
		} else if mediaType != "" && !strings.HasPrefix(mediaType, "text/") {
			filename := r.getFilename(part, params)
			if filename == "" {
				filename = "attachment"
			}
			data, _ := io.ReadAll(part)
			decodedData := r.decodeBytes(data, transferEncoding)
			attachments = append(attachments, Attachment{
				Filename: filename,
				Data:     decodedData,
			})
		}
	}

	return
}

func (r *IMAPBackup) sanitizeFilename(s string) string {
	if s == "" {
		return "attachment"
	}

	dec := new(mime.WordDecoder)
	if decoded, err := dec.DecodeHeader(s); err == nil {
		s = decoded
	}

	s = filepath.Base(s)

	reg := regexp.MustCompile(`[<>:"/\\|?*\x00-\x1f]`)
	s = reg.ReplaceAllString(s, "_")

	s = strings.Trim(s, " .")

	if len(s) > 200 {
		ext := filepath.Ext(s)
		name := strings.TrimSuffix(s, ext)
		if len(name) > 200-len(ext) {
			name = name[:200-len(ext)]
		}
		s = name + ext
	}

	if s == "" {
		s = "attachment"
	}

	return s
}

func (r *IMAPBackup) sanitizePath(s string) string {
	replacer := strings.NewReplacer(
		"/", "_",
		"\\", "_",
		":", "_",
		"*", "_",
		"?", "_",
		"\"", "_",
		"<", "_",
		">", "_",
		"|", "_",
		"\n", "_",
		"\r", "_",
	)
	result := replacer.Replace(s)
	result = strings.Trim(result, " .")

	if len(result) > 100 {
		result = result[:100]
	}

	if result == "" {
		result = "unnamed"
	}

	return result
}

func (r *IMAPBackup) saveMessage(msg *imap.Message, section *imap.BodySectionName, folder string) {
	bodyReader := msg.GetBody(section)
	if bodyReader == nil {
		r.err = fmt.Errorf("no body in message")
		return
	}

	var body []byte
	body, r.err = io.ReadAll(bodyReader)
	r.checkErr()

	var dateTime time.Time
	var from string

	if msg.Envelope != nil {
		dateTime = msg.Envelope.Date
		if len(msg.Envelope.From) > 0 {
			from = msg.Envelope.From[0].Address()
		}
	}

	if dateTime.IsZero() {
		dateTime = msg.InternalDate
	}

	if from == "" {
		from = "unknown"
	}

	safeFolderName := r.sanitizePath(folder)
	msgDirName := fmt.Sprintf("%s_%s", dateTime.Format("2006_01_02_15_04_05"), r.sanitizePath(from))
	msgDir := filepath.Join(r.output, safeFolderName, msgDirName)

	baseMsgDir := msgDir
	counter := 1
	for {
		if _, err := os.Stat(msgDir); os.IsNotExist(err) {
			break
		}
		msgDir = fmt.Sprintf("%s_%d", baseMsgDir, counter)
		counter++
	}

	r.err = os.MkdirAll(msgDir, 0750)
	r.checkErr()

	rawPath := filepath.Join(msgDir, "message.txt")
	r.writeFile(rawPath, body)

	var parsed *mail.Message
	parsed, r.err = mail.ReadMessage(strings.NewReader(string(body)))
	r.checkErr()

	htmlContent, textContent, attachments := r.extractParts(parsed)

	if htmlContent == "" && textContent != "" {
		htmlContent = r.toHTML(textContent, msg.Envelope)
	}
	htmlPath := filepath.Join(msgDir, "message.html")
	r.writeFile(htmlPath, []byte(htmlContent))

	var err error
	for _, attachment := range attachments {
		attachmentPath := filepath.Join(msgDir, r.sanitizeFilename(attachment.Filename))
		counter = 1
		ext := filepath.Ext(attachmentPath)
		nameWithoutExt := strings.TrimSuffix(attachmentPath, ext)
		for {
			if _, err = os.Stat(attachmentPath); os.IsNotExist(err) {
				break
			}
			attachmentPath = fmt.Sprintf("%s_%d%s", nameWithoutExt, counter, ext)
			counter++
		}
		r.writeFile(attachmentPath, attachment.Data)
	}
}

func (r *IMAPBackup) toHTML(text string, envelope *imap.Envelope) string {
	var sb strings.Builder

	sb.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
	sb.WriteString("<meta charset=\"UTF-8\">\n")
	sb.WriteString("<style>\n")
	sb.WriteString("body { font-family: Arial, sans-serif; margin: 20px; }\n")
	sb.WriteString(".header { background: #f5f5f5; padding: 15px; margin-bottom: 20px; border-radius: 5px; }\n")
	sb.WriteString(".header p { margin: 5px 0; }\n")
	sb.WriteString(".body { white-space: pre-wrap; font-family: inherit; }\n")
	sb.WriteString("</style>\n")
	sb.WriteString("</head>\n<body>\n")

	if envelope != nil {
		sb.WriteString("<div class=\"header\">\n")

		if len(envelope.From) > 0 {
			sb.WriteString(fmt.Sprintf("<p><strong>From:</strong> %s</p>\n", html.EscapeString(r.formatAddresses(envelope.From))))
		}
		if len(envelope.To) > 0 {
			sb.WriteString(fmt.Sprintf("<p><strong>To:</strong> %s</p>\n", html.EscapeString(r.formatAddresses(envelope.To))))
		}
		if len(envelope.Cc) > 0 {
			sb.WriteString(fmt.Sprintf("<p><strong>Cc:</strong> %s</p>\n", html.EscapeString(r.formatAddresses(envelope.Cc))))
		}
		sb.WriteString(fmt.Sprintf("<p><strong>Date:</strong> %s</p>\n", html.EscapeString(envelope.Date.Format(time.RFC1123))))
		sb.WriteString(fmt.Sprintf("<p><strong>Subject:</strong> %s</p>\n", html.EscapeString(envelope.Subject)))

		sb.WriteString("</div>\n")
	}

	sb.WriteString("<div class=\"body\">")
	sb.WriteString(html.EscapeString(text))
	sb.WriteString("</div>\n")

	sb.WriteString("</body>\n</html>")

	return sb.String()
}

func (r *IMAPBackup) writeFile(name string, data []byte) {
	r.err = os.WriteFile(name, data, 0600)
	r.checkErr()
}

func New() *IMAPBackup {
	return &IMAPBackup{
		foldersSize:  1024 * 10,
		messagesSize: 1024 * 100,
		output:       "imap_backup",
		port:         143,
		security:     "STARTTLS",
	}
}
