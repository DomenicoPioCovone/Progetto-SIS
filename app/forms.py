from flask_wtf import FlaskForm
from wtforms import PasswordField, SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=64)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=128)])
    submit = SubmitField("Accedi")


class TicketCreateForm(FlaskForm):
    title = StringField("Titolo", validators=[DataRequired(), Length(min=4, max=150)])
    department_id = SelectField("Reparto interno", coerce=int, validators=[DataRequired()])
    description = TextAreaField("Descrizione", validators=[DataRequired(), Length(min=10, max=2000)])
    submit = SubmitField("Apri Ticket")


class TicketEditForm(FlaskForm):
    title = StringField("Titolo", validators=[DataRequired(), Length(min=4, max=150)])
    description = TextAreaField("Descrizione", validators=[DataRequired(), Length(min=10, max=2000)])
    submit = SubmitField("Salva Modifiche")


class CommentForm(FlaskForm):
    body = TextAreaField("Nuovo commento (solo testo)", validators=[DataRequired(), Length(min=2, max=2000)])
    submit = SubmitField("Aggiungi Commento")


class RouteDepartmentForm(FlaskForm):
    department_id = SelectField("Smista al reparto", coerce=int, validators=[DataRequired()])
    submit = SubmitField("Smista Reparto")


class EmptyActionForm(FlaskForm):
    """Form vuoto con solo token CSRF per azioni sicure (logout, presa in carico, chiusura)."""
    submit = SubmitField("Conferma")